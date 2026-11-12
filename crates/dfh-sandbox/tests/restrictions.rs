#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

use common::{Dirs, host_python3, run, run_command, sandbox_dirs, sh, skip, userns_available};
use dfh_sandbox::{WorkerReport, WorkerRequest, cgroup, worker_command};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;

const EPERM: i32 = 1;
const ENOSYS: i32 = 38;
const USERNS: &str = "user namespaces";
const X32_BIT: i64 = 0x4000_0000;
const CLONE_NEWUSER: i64 = 0x1000_0000;
const SIGCHLD: i64 = 17;

#[cfg(target_arch = "x86_64")]
const CLONE: i64 = 56;
#[cfg(target_arch = "aarch64")]
const CLONE: i64 = 220;

#[cfg(target_arch = "x86_64")]
const DENIED: [(&str, i64); 29] = [
    ("ptrace", 101),
    ("process_vm_readv", 310),
    ("bpf", 321),
    ("perf_event_open", 298),
    ("mount", 165),
    ("umount2", 166),
    ("pivot_root", 155),
    ("chroot", 161),
    ("setns", 308),
    ("unshare", 272),
    ("keyctl", 250),
    ("add_key", 248),
    ("request_key", 249),
    ("init_module", 175),
    ("finit_module", 313),
    ("delete_module", 176),
    ("kexec_load", 246),
    ("reboot", 169),
    ("swapon", 167),
    ("settimeofday", 164),
    ("clock_settime", 227),
    ("userfaultfd", 323),
    ("io_uring_setup", 425),
    ("open_by_handle_at", 304),
    ("personality", 135),
    ("fsopen", 430),
    ("open_tree", 428),
    ("move_mount", 429),
    ("open_tree_attr", 467),
];

#[cfg(target_arch = "aarch64")]
const DENIED: [(&str, i64); 29] = [
    ("ptrace", 117),
    ("process_vm_readv", 270),
    ("bpf", 280),
    ("perf_event_open", 241),
    ("mount", 40),
    ("umount2", 39),
    ("pivot_root", 41),
    ("chroot", 51),
    ("setns", 268),
    ("unshare", 97),
    ("keyctl", 219),
    ("add_key", 217),
    ("request_key", 218),
    ("init_module", 105),
    ("finit_module", 273),
    ("delete_module", 106),
    ("kexec_load", 104),
    ("reboot", 142),
    ("swapon", 224),
    ("settimeofday", 170),
    ("clock_settime", 112),
    ("userfaultfd", 282),
    ("io_uring_setup", 425),
    ("open_by_handle_at", 265),
    ("personality", 92),
    ("fsopen", 430),
    ("open_tree", 428),
    ("move_mount", 429),
    ("open_tree_attr", 467),
];

/// Calls each system call named by number on the command line with zero arguments; prints "nr result errno".
const SYSCALLS: &str = r"import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
for nr in map(int, sys.argv[1:]):
    ctypes.set_errno(0)
    r = libc.syscall(nr, 0, 0, 0, 0, 0)
    print(nr, r, ctypes.get_errno())
";

/// The directories of a test, or `None` after the skip line when the sandbox or python3 is missing here.
fn python_dirs(test: &str) -> Option<(Dirs, PathBuf)> {
    if !userns_available() {
        skip(test, USERNS);
        return None;
    }
    let Some(python3) = host_python3() else {
        skip(test, "python3");
        return None;
    };
    Some((sandbox_dirs(), python3))
}

fn sandbox(test: &str) -> Option<Dirs> {
    if userns_available() {
        Some(sandbox_dirs())
    } else {
        skip(test, USERNS);
        None
    }
}

fn python(dirs: &Dirs, python3: &Path, script: &str, args: &[String]) -> (String, WorkerReport) {
    let mut argv = vec![python3.to_str().unwrap(), "-c", script];
    argv.extend(args.iter().map(String::as_str));
    let (out, report) = run(&dirs.exec(&argv));
    (String::from_utf8_lossy(&out).into_owned(), report)
}

/// The errno of each system call, by number, as the sandboxed program saw it.
fn errnos(dirs: &Dirs, python3: &Path, numbers: &[i64]) -> Vec<(i64, i32)> {
    let args: Vec<String> = numbers.iter().map(i64::to_string).collect();
    let (out, report) = python(dirs, python3, SYSCALLS, &args);
    assert_eq!((report.exit, &report.error), (Some(0), &None), "{out}");
    out.lines()
        .map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            assert_eq!(fields.len(), 3, "{out}");
            assert_eq!(fields[1], "-1", "{line}: the call succeeded\n{out}");
            (fields[0].parse().unwrap(), fields[2].parse().unwrap())
        })
        .collect()
}

#[test]
fn the_denied_system_calls_fail_with_eperm() {
    let Some((dirs, python3)) = python_dirs("the_denied_system_calls_fail_with_eperm") else { return };
    let numbers: Vec<i64> = DENIED.iter().map(|(_, nr)| *nr).collect();
    let seen = errnos(&dirs, &python3, &numbers);
    let expected: Vec<(i64, i32)> = numbers.iter().map(|nr| (*nr, EPERM)).collect();
    assert_eq!(seen, expected, "{DENIED:?}");
}

#[test]
fn clone3_answers_enosys_so_that_libc_falls_back_to_clone() {
    let Some((dirs, python3)) = python_dirs("clone3_answers_enosys_so_that_libc_falls_back_to_clone") else { return };
    assert_eq!(errnos(&dirs, &python3, &[435]), [(435, ENOSYS)]);
}

#[test]
fn clone_with_a_namespace_flag_fails_and_plain_fork_works() {
    let Some((dirs, python3)) = python_dirs("clone_with_a_namespace_flag_fails_and_plain_fork_works") else { return };
    let script = format!(
        r"import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
pid = os.fork()
if pid == 0:
    os._exit(7)
print('fork', os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
r = libc.syscall({CLONE}, {flags}, 0, 0, 0, 0)
if r == 0:
    os._exit(0)
print('clone', r, ctypes.get_errno())
",
        flags = CLONE_NEWUSER | SIGCHLD
    );
    let (out, report) = python(&dirs, &python3, &script, &[]);
    assert_eq!(out, format!("fork 7\nclone -1 {EPERM}\n"), "{report:?}");
}

#[test]
#[cfg(target_arch = "x86_64")]
fn the_x32_variants_are_denied_as_well() {
    let Some((dirs, python3)) = python_dirs("the_x32_variants_are_denied_as_well") else { return };
    let numbers = [165, 272, 467, 521, 539].map(|nr| X32_BIT | nr);
    let seen = errnos(&dirs, &python3, &numbers);
    assert_eq!(seen, numbers.map(|nr| (nr, EPERM)));
}

#[test]
fn an_analysis_call_cannot_open_an_internet_socket() {
    let Some((dirs, python3)) = python_dirs("an_analysis_call_cannot_open_an_internet_socket") else { return };
    let script = r"import socket
for family in (socket.AF_INET, socket.AF_INET6, socket.AF_NETLINK, socket.AF_UNIX):
    kind = socket.SOCK_DGRAM if family == socket.AF_NETLINK else socket.SOCK_STREAM
    try:
        socket.socket(family, kind)
        print(family.name, 'allowed')
    except PermissionError:
        print(family.name, 'denied')
a, b = socket.socketpair()
print('socketpair allowed')
";
    let (out, report) = python(&dirs, &python3, script, &[]);
    assert_eq!(
        out, "AF_INET denied\nAF_INET6 denied\nAF_NETLINK denied\nAF_UNIX allowed\nsocketpair allowed\n",
        "{report:?}"
    );
}

#[test]
fn a_program_cannot_gain_privileges() {
    let Some(dirs) = sandbox("a_program_cannot_gain_privileges") else { return };
    let (out, report) = sh(&dirs, "cat /proc/self/status");
    assert_eq!(report.exit, Some(0), "{out}");
    for line in [
        "NoNewPrivs:\t1",
        "CapInh:\t0000000000000000",
        "CapPrm:\t0000000000000000",
        "CapEff:\t0000000000000000",
        "CapBnd:\t0000000000000000",
        "CapAmb:\t0000000000000000",
    ] {
        assert!(out.lines().any(|l| l == line), "no {line:?} in\n{out}");
    }
    assert!(report.applied.seccomp, "{report:?}");
}

#[test]
fn core_dumps_are_disabled() {
    let Some(dirs) = sandbox("core_dumps_are_disabled") else { return };
    let (out, report) = sh(&dirs, "ulimit -c");
    assert_eq!(out, "0\n", "{report:?}");
    assert!(report.applied.rlimits, "{report:?}");
}

/// The soft limit of one line of `/proc/self/limits`, e.g. "Max processes".
fn soft_limit(limits: &str, name: &str) -> String {
    let line = limits.lines().find(|l| l.starts_with(name)).unwrap_or_else(|| panic!("no {name} in\n{limits}"));
    line[name.len()..].split_whitespace().next().unwrap().to_owned()
}

#[test]
fn without_a_call_group_rlimits_bound_memory_and_processes() {
    let Some(dirs) = sandbox("without_a_call_group_rlimits_bound_memory_and_processes") else { return };
    let mut request = dirs.exec(&["cat", "/proc/self/limits"]);
    request.limits.memory_mb = 512;
    request.limits.pids = 64;
    let (out, report) = run(&request);
    let limits = String::from_utf8(out).unwrap();
    assert_eq!(soft_limit(&limits, "Max address space"), (512u64 << 20).to_string(), "{limits}");
    assert_eq!(soft_limit(&limits, "Max processes"), "64", "{limits}");
    assert_eq!(soft_limit(&limits, "Max core file size"), "0", "{limits}");
    assert!(report.applied.rlimits && !report.applied.cgroup, "{report:?}");
}

#[test]
fn a_call_group_that_cannot_be_joined_is_missing_and_rlimits_take_over() {
    let Some(dirs) = sandbox("a_call_group_that_cannot_be_joined_is_missing_and_rlimits_take_over") else { return };
    let mut request = dirs.exec(&["cat", "/proc/self/limits"]);
    request.limits.cgroup = Some(dirs.root.path().join("no-such-group"));
    let (out, report) = run(&request);
    let limits = String::from_utf8(out).unwrap();
    assert_eq!(report.exit, Some(0), "{limits}");
    assert_eq!(report.applied.missing, ["cgroup limits"], "{report:?}");
    assert_eq!(report.applied.level, "degraded");
    assert!(!report.applied.cgroup && report.applied.rlimits, "{report:?}");
    assert_eq!(soft_limit(&limits, "Max address space"), (1024u64 << 20).to_string(), "{limits}");
}

#[test]
fn a_call_in_a_call_group_runs_inside_it_without_the_memory_rlimit() {
    const NAME: &str = "a_call_in_a_call_group_runs_inside_it_without_the_memory_rlimit";
    let Some(dirs) = sandbox(NAME) else { return };
    let Some(delegation) = cgroup::detect() else { return skip(NAME, "delegated cgroup v2") };
    let mut request = dirs.exec(&["cat", "/proc/self/cgroup", "/proc/self/limits"]);
    let group = delegation.call_group("restrictions-join", &request.limits).unwrap();
    request.limits.cgroup = Some(group.path().to_path_buf());
    let (out, report) = run(&request);
    let text = String::from_utf8(out).unwrap();
    let name = group.path().file_name().unwrap().to_str().unwrap();
    assert!(text.lines().next().unwrap().ends_with(&format!("/{name}")), "{text}");
    assert_eq!(soft_limit(&text, "Max address space"), "unlimited", "{text}");
    assert_eq!(soft_limit(&text, "Max core file size"), "0", "{text}");
    assert!(report.applied.cgroup, "{report:?}");
    assert!(report.applied.missing.is_empty(), "{report:?}");
}

/// A static 32-bit x86 program that calls `exit(0)` through `int 0x80`.
fn elf32_exit() -> Vec<u8> {
    const BASE: u32 = 0x0804_8000;
    const HEADERS: u32 = 52 + 32;
    let code: [u8; 9] = [0xb8, 1, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80];
    let size = HEADERS + code.len() as u32;
    let mut elf = vec![0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    elf.extend(2u16.to_le_bytes()); // ET_EXEC
    elf.extend(3u16.to_le_bytes()); // EM_386
    elf.extend(1u32.to_le_bytes());
    elf.extend((BASE + HEADERS).to_le_bytes());
    elf.extend(52u32.to_le_bytes());
    elf.extend(0u32.to_le_bytes());
    elf.extend(0u32.to_le_bytes());
    elf.extend(52u16.to_le_bytes());
    elf.extend(32u16.to_le_bytes());
    elf.extend(1u16.to_le_bytes());
    elf.extend([0u8; 6]);
    for word in [1, 0, BASE, BASE, size, size, 5, 0x1000] {
        elf.extend(u32::to_le_bytes(word));
    }
    elf.extend(code);
    elf
}

#[test]
#[cfg(target_arch = "x86_64")]
fn a_32_bit_program_is_killed_by_the_filter_and_the_report_says_why() {
    const NAME: &str = "a_32_bit_program_is_killed_by_the_filter_and_the_report_says_why";
    let Some(dirs) = sandbox(NAME) else { return };
    let program = dirs.tools.join("exit32");
    fs::write(&program, elf32_exit()).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    if !std::process::Command::new(&program).status().is_ok_and(|status| status.success()) {
        return skip(NAME, "32-bit emulation");
    }
    let (_, report) = run(&dirs.exec(&["exit32"]));
    assert_eq!(report.signal, Some(libc::SIGSYS), "{report:?}");
    assert_eq!(
        report.error.as_deref(),
        Some("killed by the system-call filter; 32-bit programs are not supported"),
        "{report:?}"
    );
}

/// True when this kernel enforces Landlock: a throwaway thread restricts itself, which leaves the others alone.
fn landlock_enforced() -> bool {
    use landlock::{ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetStatus};
    thread::spawn(|| {
        let status = Ruleset::default().handle_access(AccessFs::from_all(ABI::V1))?.create()?.restrict_self()?;
        Ok::<_, landlock::RulesetError>(status.ruleset != RulesetStatus::NotEnforced)
    })
    .join()
    .is_ok_and(|enforced| enforced.unwrap_or(false))
}

#[test]
fn landlock_is_applied_at_the_full_level_too() {
    const NAME: &str = "landlock_is_applied_at_the_full_level_too";
    let Some(dirs) = sandbox(NAME) else { return };
    if !landlock_enforced() {
        return skip(NAME, "landlock");
    }
    let (out, report) = sh(&dirs, "ls / >/dev/null && echo x > f && cat f && echo y > /dev/null && echo ok");
    assert_eq!(out, "x\nok\n", "{report:?}");
    assert!(report.applied.landlock_abi.is_some(), "{report:?}");
    assert_eq!((report.applied.level.as_str(), &report.applied.missing), ("full", &vec![]), "{report:?}");
}

/// A `sleep 300` whose duration carries this test's marker, so that the check below finds only its own.
fn marked_sleep(marker: &str) -> String {
    format!("sleep 300.{}{marker}", std::process::id())
}

/// Processes on the host whose command line is exactly `command`.
fn processes_running(command: &str) -> Vec<u32> {
    let wanted: Vec<u8> = command.split(' ').flat_map(|arg| arg.bytes().chain([0])).collect();
    let Ok(entries) = fs::read_dir("/proc") else { return vec![] };
    entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|cmdline| cmdline == wanted))
        .collect()
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting until {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn tree(dirs: &Dirs, sleep: &str) -> WorkerRequest {
    let mut request = dirs.exec(&["sh", "-c", &format!("{sleep} & {sleep} & wait")]);
    request.limits.timeout_s = 1;
    request
}

#[test]
fn a_call_that_exceeds_its_timeout_is_killed_with_its_whole_tree() {
    let Some(dirs) = sandbox("a_call_that_exceeds_its_timeout_is_killed_with_its_whole_tree") else { return };
    let sleep = marked_sleep("1");
    let start = Instant::now();
    let (_, report) = run(&tree(&dirs, &sleep));
    assert!(start.elapsed() < Duration::from_secs(5), "{report:?}");
    assert!(report.timed_out, "{report:?}");
    assert!(report.duration_ms < 5000, "{report:?}");
    assert_eq!(report.error, None, "{report:?}");
    assert_eq!(report.applied.level, "full", "{report:?}");
    assert!(report.applied.seccomp, "{report:?}");
    wait_until("no marked sleep is left", || processes_running(&sleep).is_empty());
}

#[test]
fn a_call_within_its_timeout_is_not_reported_as_timed_out() {
    let Some(dirs) = sandbox("a_call_within_its_timeout_is_not_reported_as_timed_out") else { return };
    let mut request = dirs.exec(&["true"]);
    request.limits.timeout_s = 1;
    let (_, report) = run(&request);
    assert_eq!((report.exit, report.timed_out), (Some(0), false), "{report:?}");
    assert!(report.duration_ms < 1000, "{report:?}");
}

#[test]
fn killing_the_worker_kills_the_program() {
    let Some(dirs) = sandbox("killing_the_worker_kills_the_program") else { return };
    let sleep = marked_sleep("2");
    let mut request = tree(&dirs, &sleep);
    request.limits.timeout_s = 60;
    let mut command = worker_command(Path::new(env!("CARGO_BIN_EXE_dfh-worker")));
    let mut child = command.stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(&serde_json::to_vec(&request).unwrap()).unwrap();
    thread::sleep(Duration::from_millis(300));
    wait_until("both marked sleeps run", || processes_running(&sleep).len() == 2);
    killpg(Pid::from_raw(i32::try_from(child.id()).unwrap()), Signal::SIGKILL).unwrap();
    child.wait().unwrap();
    wait_until("no marked sleep is left", || processes_running(&sleep).is_empty());
}

#[test]
fn a_call_killed_before_its_sandbox_was_set_up_is_not_reported_as_full() {
    let Some(dirs) = sandbox("a_call_killed_before_its_sandbox_was_set_up_is_not_reported_as_full") else { return };
    let mut request = dirs.exec(&["sleep", "3"]);
    request.limits.timeout_s = 0;
    for _ in 0..4 {
        let (_, report) = run(&request);
        assert!(report.timed_out, "{report:?}");
        if !(report.applied.seccomp && report.applied.landlock_abi.is_some() && report.applied.userns) {
            assert_eq!(report.applied.level, "degraded", "{report:?}");
        }
    }
}

/// Debug builds only: init waits this long before it asks to end with the namespace stage.
const INIT_PAUSE: &str = "DFH_TEST_INIT_PAUSE_MS";

#[test]
fn init_orphaned_before_it_could_ask_to_end_with_the_namespace_stage_runs_nothing() {
    const NAME: &str = "init_orphaned_before_it_could_ask_to_end_with_the_namespace_stage_runs_nothing";
    let Some(dirs) = sandbox(NAME) else { return };
    if !cfg!(debug_assertions) {
        return skip(NAME, "a debug build of the worker");
    }
    // The timeout kills the namespace stage while init still waits, before PR_SET_PDEATHSIG.
    let mut request = dirs.exec(&["sh", "-c", "echo ran > ran"]);
    request.limits.timeout_s = 1;
    let mut command = worker_command(Path::new(env!("CARGO_BIN_EXE_dfh-worker")));
    command.env(INIT_PAUSE, "2500");
    let start = Instant::now();
    // `run_command` returns once nothing holds the worker's stdout any more, init included.
    let (_, report) = run_command(command, &request);
    assert!(report.timed_out, "{report:?}");
    assert!(start.elapsed() >= Duration::from_millis(2500), "init did not wait: {report:?}");
    assert!(!dirs.work.join("ran").exists(), "the orphaned init ran the program");
}
