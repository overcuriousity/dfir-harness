#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{
    Dirs, free_port, host_python3, landlock_enforced, marked_sleep, processes_running, request, run, run_command,
    sandbox_dirs, skip, userns_available, wait_until,
};
use dfh_sandbox::{
    Applied, FsView, LevelRequest, NetEnforcement, UidMode, WorkerReport, WorkerRequest, fixed_path, probe_command,
    worker_command,
};

/// Debug builds only: the layers the worker treats as unavailable.
const DENY: &str = "DFH_TEST_DENY";
const USERNS_MISSING: &str = "user namespace";
const RO_INSIDE: &str = "read-only inputs inside the working directory";

fn exe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_dfh-worker"))
}

/// A worker that treats `layers` as unavailable, or `None` after the skip line in a release build, which ignores
/// the variable.
fn denying(test: &str, layers: &str) -> Option<Command> {
    if !cfg!(debug_assertions) {
        skip(test, "a debug build of the worker");
        return None;
    }
    let mut command = worker_command(exe());
    command.env(DENY, layers);
    Some(command)
}

/// Runs the request; a worker denied user namespaces must have run the call without them.
fn run_denying(command: Command, request: &WorkerRequest) -> (String, WorkerReport) {
    let userns_denied = command
        .get_envs()
        .any(|(name, value)| name == DENY && value.is_some_and(|v| v.to_string_lossy().contains("userns")));
    let (out, report) = run_command(command, request);
    if userns_denied {
        assert!(report.applied.level == "degraded" && !report.applied.userns, "{report:?}");
    }
    (String::from_utf8_lossy(&out).into_owned(), report)
}

fn sh_request(dirs: &Dirs, script: &str) -> WorkerRequest {
    dirs.exec(&["sh", "-c", script])
}

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// The first phrase of a call that fell back from the namespaces: the plain one, or the AppArmor one.
fn lacks_user_namespace(applied: &Applied) -> bool {
    applied.missing.first().is_some_and(|phrase| phrase.starts_with(USERNS_MISSING))
}

/// Tries each operation in a degraded call and prints "<name> allowed" or "<name> denied <errno>".
const ATTEMPTS: &str = r"import fcntl, os, socket, sys, termios
ro, home = sys.argv[1], sys.argv[2]
def attempt(name, operation):
    try:
        operation()
        print(name, 'allowed')
    except OSError as error:
        print(name, 'denied', error.errno)
attempt('write ro', lambda: open(ro + '/f', 'w'))
attempt('list home', lambda: os.listdir(home))
attempt('inet socket', lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
attempt('launcher environ', lambda: open('/proc/%d/environ' % os.getpgid(0), 'rb').read())
attempt('report pipe', lambda: open('/proc/%d/fd/2' % os.getppid(), 'w'))
attempt('terminal input', lambda: fcntl.ioctl(0, termios.TIOCSTI, b'x'))
attempt('write work', lambda: open('f', 'w').write('x'))
";

#[test]
fn without_user_namespaces_landlock_and_seccomp_still_restrict_the_call() {
    const NAME: &str = "without_user_namespaces_landlock_and_seccomp_still_restrict_the_call";
    let Some(command) = denying(NAME, "userns") else { return };
    if !landlock_enforced() {
        return skip(NAME, "landlock");
    }
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    let home = Path::new(&std::env::var("HOME").unwrap()).canonicalize().unwrap();
    let argv = [path(&python3), "-c", ATTEMPTS, path(&dirs.ro), path(&home)];
    let (out, report) = run_denying(command, &dirs.exec(&argv));
    // The host's /tmp gets no rule at this level, so a home directory there is out of reach as well.
    assert_eq!(
        out,
        "write ro denied 13\nlist home denied 13\ninet socket denied 1\nlauncher environ denied 13\n\
         report pipe denied 13\nterminal input denied 1\nwrite work allowed\n",
        "{report:?}"
    );
    let a = &report.applied;
    assert_eq!((a.level.as_str(), report.exit, &report.error), ("degraded", Some(0), &None), "{report:?}");
    assert!(!a.userns && !a.mountns && !a.pidns && !a.netns && !a.ipcns && !a.utsns, "{report:?}");
    assert!(a.landlock_abi.is_some() && a.seccomp && a.rlimits, "{report:?}");
    assert_eq!(a.uid, UidMode::Invoking, "{report:?}");
    assert!(lacks_user_namespace(a), "{report:?}");
    assert!(!dirs.ro.join("f").exists());
}

#[test]
fn the_degraded_level_says_what_is_missing() {
    let Some(command) = denying("the_degraded_level_says_what_is_missing", "userns") else { return };
    let dirs = sandbox_dirs();
    let (_, report) = run_denying(command, &sh_request(&dirs, "true"));
    let missing = &report.applied.missing;
    assert_eq!(missing.first().map(String::as_str), Some(USERNS_MISSING), "{report:?}");
    for phrase in ["fresh /tmp", "fresh /proc"] {
        assert!(missing.iter().any(|m| m == phrase), "no {phrase:?} in {missing:?}");
    }
    assert_eq!(missing.iter().any(|m| m == "credential masking"), Path::new("/etc/shadow").exists(), "{missing:?}");
    assert!(!missing.iter().any(|m| m == RO_INSIDE), "{missing:?}");

    let inside = dirs.work.join("in");
    fs::create_dir(&inside).unwrap();
    let view = FsView { ro_paths: vec![dirs.ro.clone(), inside], ..dirs.view() };
    let (_, report) = run_denying(denying("", "userns").unwrap(), &request(view, &["true"]));
    assert!(report.applied.missing.iter().any(|m| m == RO_INSIDE), "{report:?}");
}

#[test]
fn without_a_user_namespace_or_a_call_group_the_missing_process_count_limit_is_named() {
    const NAME: &str = "without_a_user_namespace_or_a_call_group_the_missing_process_count_limit_is_named";
    let Some(command) = denying(NAME, "userns") else { return };
    let dirs = sandbox_dirs();
    let (_, report) = run_denying(command, &sh_request(&dirs, "true"));
    assert!(report.applied.rlimits, "{report:?}");
    assert!(report.applied.missing.iter().any(|m| m == "process count limit"), "{report:?}");
    if userns_available() {
        let (_, report) = run(&sh_request(&dirs, "true"));
        assert!(!report.applied.missing.iter().any(|m| m == "process count limit"), "{report:?}");
    }
}

#[test]
fn without_landlock_the_mount_namespace_alone_restricts() {
    const NAME: &str = "without_landlock_the_mount_namespace_alone_restricts";
    if !userns_available() {
        return skip(NAME, "user namespaces");
    }
    let Some(command) = denying(NAME, "landlock") else { return };
    let dirs = sandbox_dirs();
    let home = Path::new(&std::env::var("HOME").unwrap()).canonicalize().unwrap();
    let script = format!("echo x > {}/f; ls -A {} 2>&1; echo x > f && cat f", path(&dirs.ro), path(&home));
    let (out, report) = run_denying(command, &sh_request(&dirs, &script));
    assert!(out.contains("Read-only file system") && out.ends_with("x\n"), "{out}");
    let towards = dirs.work.strip_prefix(&home).ok().and_then(|rest| rest.components().next());
    if towards.is_none() {
        assert!(out.contains("No such file or directory"), "{out}");
    }
    let a = &report.applied;
    assert_eq!((a.level.as_str(), &a.missing, a.landlock_abi), ("degraded", &vec!["landlock".to_owned()], None));
    assert!(a.userns && a.mountns && a.seccomp, "{report:?}");
    assert!(!dirs.ro.join("f").exists());
}

#[test]
fn with_nothing_available_the_call_still_runs_and_says_so() {
    const NAME: &str = "with_nothing_available_the_call_still_runs_and_says_so";
    let Some(command) = denying(NAME, "userns,landlock,seccomp") else { return };
    let dirs = sandbox_dirs();
    let (out, report) = run_denying(command, &sh_request(&dirs, "echo ran"));
    assert_eq!((out.as_str(), report.exit, &report.error), ("ran\n", Some(0), &None), "{report:?}");
    let a = &report.applied;
    assert_eq!(a.level, "degraded");
    assert!(a.landlock_abi.is_none() && !a.seccomp && !a.userns, "{report:?}");
    for phrase in [USERNS_MISSING, "landlock", "seccomp"] {
        assert!(a.missing.iter().any(|m| m == phrase), "no {phrase:?} in {:?}", a.missing);
    }
}

/// A flat call's `HOME` and `TMPDIR` are side by side in its private directory.
fn expected_environment(dirs: &Dirs, home: &str) -> BTreeSet<String> {
    let path: Vec<String> = fixed_path(&dirs.view()).iter().map(|p| p.display().to_string()).collect();
    let tmp = Path::new(home).with_file_name("tmp");
    [
        format!("PATH={}", path.join(":")),
        format!("HOME={home}"),
        format!("TMPDIR={}", tmp.display()),
        "LANG=C.UTF-8".into(),
        "TZ=UTC".into(),
        "TERM=dumb".into(),
        "CASE=7".into(),
    ]
    .into()
}

/// The environment of the call, its `HOME` and `TMPDIR` on their own, and whether each is an empty, private,
/// writable directory below the host's `/tmp` that is gone after the call.
fn check_environment_and_home(dirs: &Dirs, mut run: impl FnMut(WorkerRequest) -> (String, WorkerReport)) {
    let mut env = dirs.exec(&["env"]);
    env.env.insert("CASE".into(), "7".into());
    let (out, report) = run(env);
    assert_eq!((report.exit, &report.error), (Some(0), &None), "{out}");
    let home = out.lines().find_map(|line| line.strip_prefix("HOME=")).unwrap_or_else(|| panic!("no HOME in {out}"));
    let seen: BTreeSet<String> = out.lines().map(str::to_owned).collect();
    assert_eq!(seen, expected_environment(dirs, home), "{out}");
    for variable in ["HOME", "TMPDIR"] {
        let script = format!(
            "echo \"${variable}\"; ls -A \"${variable}\"; stat -c %a \"${variable}\"; touch \"${variable}/x\" && echo written"
        );
        let (out, report) = run(dirs.exec(&["sh", "-c", &script]));
        let (dir, rest) = out.split_once('\n').unwrap_or_else(|| panic!("{out}"));
        assert_eq!(rest, "700\nwritten\n", "{variable} {report:?}");
        let dir = Path::new(dir);
        assert!(dir.starts_with("/tmp") && dir != Path::new("/tmp"), "{}", dir.display());
        let private = dir.parent().unwrap();
        assert!(!private.exists(), "the private directory {} was left behind", private.display());
    }
}

#[test]
fn off_runs_a_plain_child_with_the_clean_environment_and_the_timeout() {
    let dirs = sandbox_dirs();
    let off = |mut request: WorkerRequest| {
        request.level = LevelRequest::Off;
        let (out, report) = run(&request);
        assert_eq!(report.applied, Applied { level: "off".into(), ..Applied::default() }, "{report:?}");
        (String::from_utf8(out).unwrap(), report)
    };
    check_environment_and_home(&dirs, off);

    let sleep = marked_sleep("71");
    let mut tree = dirs.exec(&["sh", "-c", &format!("{sleep} & {sleep} & wait")]);
    tree.level = LevelRequest::Off;
    tree.limits.timeout_s = 1;
    let start = Instant::now();
    let (_, report) = run(&tree);
    assert!(start.elapsed() < Duration::from_secs(5), "{report:?}");
    assert!(report.timed_out, "{report:?}");
    assert_eq!(report.applied.level, "off");
    wait_until("no marked sleep is left", || processes_running(&sleep).is_empty());
}

#[test]
fn a_degraded_call_gets_the_documented_environment_and_a_private_home_that_is_removed_afterwards() {
    const NAME: &str = "a_degraded_call_gets_the_documented_environment_and_a_private_home_that_is_removed_afterwards";
    if denying(NAME, "userns").is_none() {
        return;
    }
    let dirs = sandbox_dirs();
    check_environment_and_home(&dirs, |request| run_denying(denying(NAME, "userns").unwrap(), &request));
}

#[test]
fn a_degraded_call_that_exceeds_its_timeout_is_killed_with_its_whole_tree() {
    const NAME: &str = "a_degraded_call_that_exceeds_its_timeout_is_killed_with_its_whole_tree";
    let Some(command) = denying(NAME, "userns") else { return };
    let dirs = sandbox_dirs();
    // The second sleep leaves the process group; the launcher adopts it once its parent shell is killed.
    let sleep = marked_sleep("72");
    let mut request = sh_request(&dirs, &format!("{sleep} & setsid {sleep} & wait"));
    request.limits.timeout_s = 1;
    let start = Instant::now();
    let (_, report) = run_denying(command, &request);
    assert!(start.elapsed() < Duration::from_secs(5), "{report:?}");
    assert!(report.timed_out, "{report:?}");
    assert_eq!((report.applied.level.as_str(), &report.error), ("degraded", &None), "{report:?}");
    wait_until("no marked sleep is left", || processes_running(&sleep).is_empty());
}

#[test]
fn a_degraded_call_ends_when_the_program_exits_and_takes_its_lingering_children_along() {
    const NAME: &str = "a_degraded_call_ends_when_the_program_exits_and_takes_its_lingering_children_along";
    let Some(command) = denying(NAME, "userns") else { return };
    let dirs = sandbox_dirs();
    let sleep = marked_sleep("73");
    let start = Instant::now();
    let (out, report) = run_denying(command, &sh_request(&dirs, &format!("{sleep} & setsid {sleep} & echo started")));
    assert_eq!((out.as_str(), report.exit, report.timed_out), ("started\n", Some(0), false), "{report:?}");
    assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
    wait_until("no marked sleep is left", || processes_running(&sleep).is_empty());
}

#[test]
fn a_degraded_program_runs_without_capabilities_and_with_no_new_privs() {
    const NAME: &str = "a_degraded_program_runs_without_capabilities_and_with_no_new_privs";
    let Some(command) = denying(NAME, "userns") else { return };
    let dirs = sandbox_dirs();
    let (out, report) = run_denying(command, &dirs.exec(&["cat", "/proc/self/status"]));
    assert_eq!(report.exit, Some(0), "{out}");
    for line in
        ["NoNewPrivs:\t1", "CapInh:\t0000000000000000", "CapPrm:\t0000000000000000", "CapEff:\t0000000000000000"]
    {
        assert!(out.lines().any(|l| l == line), "no {line:?} in\n{out}");
    }
}

#[test]
fn a_degraded_call_refuses_an_input_reached_through_a_link() {
    let Some(command) = denying("a_degraded_call_refuses_an_input_reached_through_a_link", "userns") else { return };
    let dirs = sandbox_dirs();
    fs::create_dir_all(dirs.work.join("sub/ev")).unwrap();
    symlink("sub", dirs.work.join("link")).unwrap();
    let view = FsView { ro_paths: vec![dirs.work.join("link/ev")], ..dirs.view() };
    let (out, report) = run_denying(command, &request(view, &["touch", "ran"]));
    let error = report.error.clone().unwrap_or_default();
    assert!(error.contains("symbolic link"), "{error:?} {out}");
    assert_eq!(report.exit, None, "{report:?}");
    assert!(!dirs.work.join("ran").exists());
}

#[test]
fn a_degraded_network_call_says_it_has_no_network_namespace() {
    const NAME: &str = "a_degraded_network_call_says_it_has_no_network_namespace";
    let Some(command) = denying(NAME, "userns") else { return };
    let dirs = sandbox_dirs();
    let socket = dirs.root.path().canonicalize().unwrap().join("proxy.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let mut request = sh_request(&dirs, "true");
    request.call =
        dfh_sandbox::CallKind::Network(dfh_sandbox::NetworkRoute { proxy_socket: socket, port: free_port() });
    let (_, report) = run_denying(command, &request);
    let a = &report.applied;
    assert!(a.missing.iter().any(|m| m == "network namespace"), "{report:?}");
    let expected = if a.landlock_abi.is_some_and(|abi| abi >= 4) {
        NetEnforcement::LandlockPort
    } else {
        NetEnforcement::ProxyEnvOnly
    };
    assert_eq!(a.net, expected, "{report:?}");
}

#[test]
fn without_user_namespaces_on_this_kernel_the_call_falls_back_by_itself() {
    const NAME: &str = "without_user_namespaces_on_this_kernel_the_call_falls_back_by_itself";
    if userns_available() {
        return skip(NAME, "a kernel that refuses user namespaces");
    }
    let dirs = sandbox_dirs();
    let (out, report) = run(&sh_request(&dirs, "echo ran"));
    assert_eq!(String::from_utf8_lossy(&out), "ran\n", "{report:?}");
    assert_eq!((report.applied.level.as_str(), report.exit, &report.error), ("degraded", Some(0), &None));
    assert!(lacks_user_namespace(&report.applied), "{report:?}");
    eprintln!("{NAME}: {}", report.applied.summary());
}

fn probe(command: &mut Command, view: Option<&FsView>) -> Applied {
    let mut child = command.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    if let Some(view) = view {
        stdin.write_all(&serde_json::to_vec(view).unwrap()).unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"))
}

#[test]
fn the_probe_prints_the_layers_this_machine_offers() {
    let out = probe_command(exe()).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let applied: Applied = serde_json::from_slice(&out.stdout).unwrap();
    let summary = applied.summary();
    assert!(summary == "full" || summary.starts_with("degraded: "), "{summary}");
    eprintln!("the_probe_prints_the_layers_this_machine_offers: {summary} (landlock {:?})", applied.landlock_abi);
    assert_eq!(applied.userns, userns_available(), "{applied:?}");
    if applied.userns && landlock_enforced() {
        assert_eq!(summary, "full", "{applied:?}");
    }
}

#[test]
fn the_probe_without_user_namespaces_names_read_only_inputs_it_cannot_protect() {
    const NAME: &str = "the_probe_without_user_namespaces_names_read_only_inputs_it_cannot_protect";
    if !cfg!(debug_assertions) {
        return skip(NAME, "a debug build of the worker");
    }
    let applied = probe(probe_command(exe()).env(DENY, "userns"), None);
    assert_eq!(applied.level, "degraded");
    assert!(lacks_user_namespace(&applied), "{applied:?}");
    assert!(!applied.missing.iter().any(|m| m == RO_INSIDE), "{applied:?}");

    let dirs = sandbox_dirs();
    let inside = dirs.work.join("evidence");
    fs::create_dir(&inside).unwrap();
    let view = FsView { ro_paths: vec![inside], ..dirs.view() };
    let applied = probe(probe_command(exe()).env(DENY, "userns"), Some(&view));
    assert!(applied.missing.iter().any(|m| m == RO_INSIDE), "{applied:?}");
    assert!(applied.summary().contains(RO_INSIDE), "{}", applied.summary());
}

fn full() -> Applied {
    Applied {
        level: "full".into(),
        userns: true,
        mountns: true,
        pidns: true,
        netns: true,
        ipcns: true,
        utsns: true,
        landlock_abi: Some(6),
        seccomp: true,
        rlimits: true,
        uid: UidMode::Invoking,
        net: NetEnforcement::Namespace,
        ..Applied::default()
    }
}

fn no_userns() -> Applied {
    Applied {
        level: "degraded".into(),
        landlock_abi: Some(6),
        seccomp: true,
        rlimits: true,
        uid: UidMode::Invoking,
        missing: vec![USERNS_MISSING.into()],
        ..Applied::default()
    }
}

fn off() -> Applied {
    Applied { level: "off".into(), ..Applied::default() }
}

#[test]
fn the_summary_is_one_short_phrase() {
    assert_eq!(full().summary(), "full");
    assert_eq!(no_userns().summary(), "degraded: no user namespace");
    assert_eq!(off().summary(), "off");
    let more = Applied { missing: vec![USERNS_MISSING.into(), "fresh /tmp".into(), RO_INSIDE.into()], ..no_userns() };
    assert_eq!(more.summary(), format!("degraded: no user namespace, fresh /tmp, {RO_INSIDE}"));
    let unreported = Applied { level: "degraded".into(), ..Applied::default() };
    assert_eq!(unreported.summary(), "degraded: the call ended before the sandbox was set up");
}

#[test]
fn a_program_cannot_push_input_into_a_terminal_at_the_full_level_either() {
    const NAME: &str = "a_program_cannot_push_input_into_a_terminal_at_the_full_level_either";
    if !userns_available() {
        return skip(NAME, "user namespaces");
    }
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    let script = "import fcntl, termios\ntry:\n    fcntl.ioctl(0, termios.TIOCSTI, b'x')\nexcept OSError as e:\n    print(e.errno)\n";
    let (out, report) = run(&dirs.exec(&[path(&python3), "-c", script]));
    assert_eq!(String::from_utf8_lossy(&out), "1\n", "{report:?}");
}

#[test]
fn a_tools_directory_entry_stays_executable_at_the_degraded_level() {
    const NAME: &str = "a_tools_directory_entry_stays_executable_at_the_degraded_level";
    let Some(command) = denying(NAME, "userns") else { return };
    let dirs = sandbox_dirs();
    let tool = dirs.tools.join("hello");
    fs::write(&tool, "#!/bin/sh\necho hello from the tools directory\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let (out, report) = run_denying(command, &dirs.exec(&["hello"]));
    assert_eq!(out, "hello from the tools directory\n", "{report:?}");
}

/// Reaches out of the call: a signal to a process of the same user, an abstract and a path Unix socket outside
/// the view, and a write to the host's /proc. Prints "<name> allowed" or "<name> denied <errno>".
const REACHES: &str = r"import os, socket, sys
pid, name, path = int(sys.argv[1]), sys.argv[2], sys.argv[3]
def attempt(what, operation):
    try:
        operation()
        print(what, 'allowed')
    except OSError as error:
        print(what, 'denied', error.errno)
attempt('signal', lambda: os.kill(pid, 0))
attempt('abstract socket', lambda: socket.socket(socket.AF_UNIX).connect('\0' + name))
attempt('path socket', lambda: socket.socket(socket.AF_UNIX).connect(path))
attempt('proc write', lambda: open('/proc/self/comm', 'w').write('x'))
";

#[test]
fn without_user_namespaces_the_call_is_scoped_or_says_what_it_can_reach() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener};
    const NAME: &str = "without_user_namespaces_the_call_is_scoped_or_says_what_it_can_reach";
    let Some(command) = denying(NAME, "userns") else { return };
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    let mut outside = Command::new("sleep").arg("30").spawn().unwrap();
    let abstract_name = format!("dfh-levels-{}", std::process::id());
    let _abstract = UnixListener::bind_addr(&SocketAddr::from_abstract_name(&abstract_name).unwrap()).unwrap();
    let socket = dirs.root.path().canonicalize().unwrap().join("outside.sock");
    let _path = UnixListener::bind(&socket).unwrap();
    let pid = outside.id().to_string();
    let argv = [path(&python3), "-c", REACHES, &pid, &abstract_name, path(&socket)];
    let (out, report) = run_denying(command, &dirs.exec(&argv));
    let _ = outside.kill();
    let _ = outside.wait();
    let a = &report.applied;
    let abi = a.landlock_abi.unwrap_or(0);
    let has = |phrase: &str| a.missing.iter().any(|m| m == phrase);
    let expected = |denied: bool, errno: i32| if denied { format!("denied {errno}") } else { "allowed".into() };
    let scoped = abi >= 6;
    assert_eq!(
        out,
        format!(
            "signal {}\nabstract socket {}\npath socket {}\nproc write {}\n",
            expected(scoped, 1),
            expected(scoped, 1),
            expected(abi >= 9, 13),
            expected(abi >= 1, 13),
        ),
        "{report:?}"
    );
    assert_eq!(has("process isolation"), !scoped, "{report:?}");
    assert_eq!(has("network namespace"), abi < 9 || !a.seccomp, "{report:?}");
}

#[test]
fn a_kernel_that_refuses_a_fresh_proc_gets_the_hosts_read_only_and_says_so() {
    use nix::mount::{MsFlags, mount};
    use nix::sched::{CloneFlags, unshare};
    const NAME: &str = "a_kernel_that_refuses_a_fresh_proc_gets_the_hosts_read_only_and_says_so";
    if !userns_available() {
        return skip(NAME, "user namespaces");
    }
    if !nix::unistd::geteuid().is_root() {
        return skip(NAME, "root, to mask a part of /proc");
    }
    let dirs = sandbox_dirs();
    // A thread of its own in a private mount namespace masks /proc/sys, as a container runtime masks parts of
    // /proc; the worker it starts inherits that namespace, and the rest of the tests do not see the mask.
    let (out, report) = std::thread::spawn(move || {
        unshare(CloneFlags::CLONE_NEWNS).unwrap();
        mount(None::<&str>, "/", None::<&str>, MsFlags::MS_REC | MsFlags::MS_PRIVATE, None::<&str>).unwrap();
        mount(Some("tmpfs"), "/proc/sys", Some("tmpfs"), MsFlags::empty(), None::<&str>).unwrap();
        let script = "ls -A /proc/sys; touch /proc/sys/x; echo x > /proc/self/comm; grep -c ^Pid: /proc/self/status";
        let (out, report) = run(&sh_request(&dirs, script));
        (String::from_utf8_lossy(&out).into_owned(), report)
    })
    .join()
    .unwrap();
    assert!(out.contains("Read-only file system") && out.ends_with("1\n"), "{out}{report:?}");
    if report.applied.landlock_abi.is_some() {
        assert!(out.contains("Permission denied"), "{out}");
    }
    assert!(!out.lines().next().unwrap_or_default().contains("kernel"), "the mask was not kept: {out}");
    let a = &report.applied;
    assert_eq!((a.level.as_str(), &a.missing), ("degraded", &vec!["fresh /proc".to_owned()]), "{report:?}");
    assert!(a.userns && a.pidns && a.seccomp, "{report:?}");
}

/// The worker as uid 65534, for a test run as root; `None` when that cannot be arranged here.
fn worker_as_nobody() -> Option<Command> {
    if !nix::unistd::geteuid().is_root() || !Path::new("/usr/bin/setpriv").exists() {
        return None;
    }
    let as_nobody = |args: &[&str]| {
        let mut command = Command::new("/usr/bin/setpriv");
        command.args(["--reuid", "65534", "--regid", "65534", "--clear-groups", path(exe()), dfh_sandbox::WORKER_ARG]);
        command.args(args);
        command
    };
    let userns = as_nobody(&["probe-userns"]).stdin(Stdio::null()).stderr(Stdio::null()).status();
    if !userns.is_ok_and(|status| status.success()) {
        return None;
    }
    let mut command = as_nobody(&[]);
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
    Some(command)
}

#[test]
fn an_input_the_user_cannot_reach_fails_the_call_instead_of_falling_back() {
    const NAME: &str = "an_input_the_user_cannot_reach_fails_the_call_instead_of_falling_back";
    if worker_as_nobody().is_none() {
        return skip(NAME, "root and setpriv, to run the worker as another user, with user namespaces for it");
    }
    let dirs = sandbox_dirs();
    // The directories are root's; uid 65534 may pass through them but not into `locked`.
    fs::set_permissions(dirs.root.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let locked = dirs.work.join("locked");
    fs::create_dir_all(locked.join("ev")).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dirs.root.path().canonicalize().unwrap().join("proxy.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let view = FsView { ro_paths: vec![locked.join("ev")], outputs_dir: None, ..dirs.view() };
    let analysis = request(view, &["sh", "-c", "echo program ran"]);
    let route = dfh_sandbox::NetworkRoute { proxy_socket: socket, port: free_port() };
    let network = WorkerRequest { call: dfh_sandbox::CallKind::Network(route), ..analysis.clone() };
    for request in [network, analysis] {
        let (out, report) = run_command(worker_as_nobody().unwrap(), &request);
        let out = String::from_utf8_lossy(&out);
        let error = report.error.clone().unwrap_or_default();
        assert!(!out.contains("program ran") && report.exit.is_none(), "{out} {report:?}");
        assert!(error.contains(path(&locked.join("ev"))) && error.contains("EACCES"), "{report:?}");
        assert!(!report.applied.missing.iter().any(|m| m.starts_with(USERNS_MISSING)), "{report:?}");
    }
}
