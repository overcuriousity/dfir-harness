#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use common::{Dirs, request, run, run_command, sandbox_dirs, sandbox_dirs_in, sh, skip, userns_available};
use dfh_sandbox::{CallKind, FsView, NetworkRoute, ToolRequest, UidMode, WORKER_ARG, fixed_path};
use nix::mount::{MntFlags, MsFlags, mount, umount2};

const USERNS: &str = "user namespaces";

/// Prints the skip line and returns `None` when the sandbox cannot run here.
fn dirs(test: &str) -> Option<Dirs> {
    if userns_available() {
        Some(sandbox_dirs())
    } else {
        skip(test, USERNS);
        None
    }
}

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn the_working_directory_is_writable() {
    let Some(dirs) = dirs("the_working_directory_is_writable") else { return };
    let (out, report) = sh(&dirs, "pwd && echo x > f && cat f");
    assert_eq!(out, format!("{}\nx\n", dirs.work.display()), "{report:?}");
    assert_eq!(report.exit, Some(0));
    assert_eq!(fs::read_to_string(dirs.work.join("f")).unwrap(), "x\n");
}

#[test]
fn a_read_only_input_cannot_be_written() {
    let Some(dirs) = dirs("a_read_only_input_cannot_be_written") else { return };
    fs::write(dirs.ro.join("evidence"), "e").unwrap();
    let (out, report) = sh(&dirs, &format!("cat {0}/evidence && echo x > {0}/f", path(&dirs.ro)));
    assert!(out.starts_with('e') && out.contains("Read-only file system"), "{out}");
    assert_ne!(report.exit, Some(0));
    assert!(!dirs.ro.join("f").exists());
}

/// Unmounts on drop, so that a failing test leaves no mount behind.
struct Mounted<'a>(&'a Path);

impl Drop for Mounted<'_> {
    fn drop(&mut self) {
        let _ = umount2(self.0, MntFlags::MNT_DETACH);
    }
}

#[test]
fn a_nested_mount_keeps_its_access_time_flags_and_turns_read_only() {
    const NAME: &str = "a_nested_mount_keeps_its_access_time_flags_and_turns_read_only";
    let Some(dirs) = dirs(NAME) else { return };
    if !nix::unistd::geteuid().is_root() {
        return skip(NAME, "root, to mount a file system below the read-only input");
    }
    let sub = dirs.ro.join("sub");
    fs::create_dir(&sub).unwrap();
    // The kernel locks the access-time flags of an inherited mount as a group; strict plus nodiratime is the
    // mix that a remount carrying single flags would turn into relatime.
    mount(Some("tmpfs"), &sub, Some("tmpfs"), MsFlags::MS_STRICTATIME | MsFlags::MS_NODIRATIME, None::<&str>).unwrap();
    let _mounted = Mounted(&sub);
    let (out, report) = sh(&dirs, &format!("grep ' {} ' /proc/self/mountinfo; touch {}/f", path(&sub), path(&sub)));
    assert_eq!(report.error, None, "{out}");
    assert!(out.contains("Read-only file system"), "{out}");
    let options = out.lines().next().unwrap().split(' ').nth(5).unwrap();
    assert!(options.split(',').any(|o| o == "ro") && options.split(',').any(|o| o == "nodiratime"), "{out}");
    assert!(!options.split(',').any(|o| o == "relatime" || o == "noatime"), "{out}");
    assert!(!sub.join("f").exists());
}

#[test]
fn a_read_only_input_cannot_be_written_through_a_nested_mount() {
    const NAME: &str = "a_read_only_input_cannot_be_written_through_a_nested_mount";
    let Some(dirs) = dirs(NAME) else { return };
    if !nix::unistd::geteuid().is_root() {
        return skip(NAME, "root, to mount a file system below the read-only input");
    }
    let sub = dirs.ro.join("sub");
    fs::create_dir(&sub).unwrap();
    mount(Some("tmpfs"), &sub, Some("tmpfs"), MsFlags::empty(), None::<&str>).unwrap();
    let _mounted = Mounted(&sub);
    let (out, report) = sh(&dirs, &format!("touch {}/f", path(&sub)));
    assert!(out.contains("Read-only file system"), "{out}");
    assert_ne!(report.exit, Some(0));
    assert!(!sub.join("f").exists());
}

#[test]
fn a_program_in_the_working_directory_cannot_be_executed() {
    let Some(dirs) = dirs("a_program_in_the_working_directory_cannot_be_executed") else { return };
    fs::copy("/usr/bin/true", dirs.work.join("true")).unwrap();
    // The harness resolves no program there; the sandbox refuses it all the same.
    let mut request = dirs.exec(&["true"]);
    request.tool = ToolRequest::Exec { program: dirs.work.join("true"), argv: vec!["./true".into()] };
    let (out, report) = run(&request);
    let out = String::from_utf8_lossy(&out);
    assert!(out.contains("Permission denied"), "{out}");
    assert_eq!(report.exit, Some(126), "{report:?}");
    assert_eq!(report.error, None);
}

#[test]
fn a_script_in_the_working_directory_runs_through_its_interpreter() {
    let Some(dirs) = dirs("a_script_in_the_working_directory_runs_through_its_interpreter") else { return };
    fs::write(dirs.work.join("s.sh"), "echo ran \"$0\"\n").unwrap();
    let (out, report) = run(&dirs.exec(&["sh", "./s.sh"]));
    assert_eq!(String::from_utf8_lossy(&out), "ran ./s.sh\n");
    assert_eq!(report.exit, Some(0));
}

#[test]
fn the_home_directory_the_config_and_the_session_log_are_absent() {
    let Some(dirs) = dirs("the_home_directory_the_config_and_the_session_log_are_absent") else { return };
    let base = dirs.work.parent().unwrap();
    for (dir, file) in [("config", "config.toml"), ("session", "log.jsonl")] {
        fs::create_dir(base.join(dir)).unwrap();
        fs::write(base.join(dir).join(file), "secret").unwrap();
    }
    fs::write(base.join("canary"), "secret").unwrap();
    let home = Path::new(&std::env::var("HOME").unwrap()).canonicalize().unwrap();
    let (out, report) = sh(
        &dirs,
        &format!(
            "ls -A {home} 2>/dev/null; echo home=$?; for p in config session canary; do ls -d {base}/$p; done; true",
            home = path(&home),
            base = path(base)
        ),
    );
    assert_eq!(report.exit, Some(0), "{out}");
    // On CI the checkout lies below the home directory: then exactly one entry, the way towards it, is shown.
    let towards = dirs.work.strip_prefix(&home).ok().and_then(|rest| rest.components().next());
    let (listing, status) = out.split_once("home=").unwrap();
    match towards {
        Some(entry) => assert_eq!(listing, format!("{}\n", entry.as_os_str().to_str().unwrap())),
        None => assert!(listing.is_empty() && !status.starts_with('0'), "{out}"),
    }
    for p in ["config", "session", "canary"] {
        let line = format!("ls: cannot access '{}/{p}': No such file or directory", base.display());
        assert!(out.contains(&line), "{p}: {out}");
    }
}

#[test]
fn stored_outputs_are_readable_and_not_writable() {
    let Some(dirs) = dirs("stored_outputs_are_readable_and_not_writable") else { return };
    fs::write(dirs.outputs.join("t1"), "earlier output\n").unwrap();
    let (out, report) = sh(&dirs, &format!("cat {0}/t1 && echo x > {0}/t2", path(&dirs.outputs)));
    assert!(out.starts_with("earlier output\n") && out.contains("Read-only file system"), "{out}");
    assert_ne!(report.exit, Some(0));
}

#[test]
fn a_masked_directory_inside_the_working_directory_is_empty_and_outputs_inside_it_stay_readable() {
    let Some(dirs) =
        dirs("a_masked_directory_inside_the_working_directory_is_empty_and_outputs_inside_it_stay_readable")
    else {
        return;
    };
    let session = dirs.work.join("data/session");
    let blobs = session.join("blobs");
    fs::create_dir_all(&blobs).unwrap();
    fs::write(session.join("log.jsonl"), "secret").unwrap();
    fs::write(blobs.join("b1"), "stored\n").unwrap();
    let view = FsView { outputs_dir: Some(blobs.clone()), masked: vec![dirs.work.join("data")], ..dirs.view() };
    let script = format!(
        "ls -A {0}; cat {1}/b1; echo x > {0}/f; ls {2}/log.jsonl",
        path(&dirs.work.join("data")),
        path(&blobs),
        path(&session)
    );
    let (out, report) = run(&request(view, &["sh", "-c", &script]));
    let out = String::from_utf8_lossy(&out);
    assert_eq!(report.error, None, "{out}");
    assert!(out.starts_with("session\nstored\n"), "{out}");
    assert!(out.contains("Read-only file system") && out.contains("No such file or directory"), "{out}");
    assert!(!dirs.work.join("data/f").exists());
}

#[test]
fn renaming_a_directory_above_an_input_or_a_masked_path_fails_inside_the_call() {
    let Some(dirs) = dirs("renaming_a_directory_above_an_input_or_a_masked_path_fails_inside_the_call") else {
        return;
    };
    fs::create_dir_all(dirs.work.join("evidence/img")).unwrap();
    fs::write(dirs.work.join("evidence/img/disk.txt"), "REAL\n").unwrap();
    fs::create_dir_all(dirs.work.join(".config/dfir-harness")).unwrap();
    fs::write(dirs.work.join(".config/dfir-harness/allow.toml"), "").unwrap();
    let view = FsView {
        ro_paths: vec![dirs.work.join("evidence/img")],
        masked: vec![dirs.work.join(".config/dfir-harness/allow.toml")],
        ..dirs.view()
    };
    let script = "mv evidence moved; echo evidence=$?; mv .config x; echo config=$?; \
                  mv .config/dfir-harness y; echo harness=$?";
    let (out, report) = run(&request(view, &["sh", "-c", script]));
    let out = String::from_utf8_lossy(&out);
    assert_eq!(report.error, None, "{out}");
    assert!(out.contains("evidence=1\n") && out.contains("config=1\n") && out.contains("harness=1\n"), "{out}");
    assert!(out.contains("Device or resource busy"), "{out}");
    assert_eq!(fs::read_to_string(dirs.work.join("evidence/img/disk.txt")).unwrap(), "REAL\n");
    assert!(dirs.work.join(".config/dfir-harness/allow.toml").is_file());
    assert!(!dirs.work.join("moved").exists() && !dirs.work.join("x").exists());
}

#[test]
fn a_masked_path_that_does_not_exist_fails_the_call() {
    let Some(dirs) = dirs("a_masked_path_that_does_not_exist_fails_the_call") else { return };
    let gone = dirs.work.join(".cfg/allow.toml");
    let view = FsView { masked: vec![gone.clone()], ..dirs.view() };
    let (out, report) = run(&request(view, &["sh", "-c", "mkdir -p .cfg && echo planted > .cfg/allow.toml"]));
    let error = report.error.unwrap_or_default();
    assert!(error.contains(path(&gone)) && error.ends_with('.'), "{error:?} {}", String::from_utf8_lossy(&out));
    assert_eq!(report.exit, None);
    assert!(!gone.exists());
}

#[test]
fn tmp_is_fresh_and_forbids_execution() {
    let Some(dirs) = dirs("tmp_is_fresh_and_forbids_execution") else { return };
    let _canary = tempfile::NamedTempFile::new_in("/tmp").unwrap();
    let script = "ls -A /tmp && cp /usr/bin/true /tmp/t && /tmp/t";
    let (out, report) = sh(&dirs, script);
    assert!(out.starts_with("home\n") && out.contains("Permission denied"), "{out}");
    assert_ne!(report.exit, Some(0));
    let (out, report) = run(&request(FsView { tmp_exec: true, ..dirs.view() }, &["sh", "-c", script]));
    assert_eq!(String::from_utf8_lossy(&out), "home\n");
    assert_eq!(report.exit, Some(0));
}

#[test]
fn etc_shadow_is_empty_and_etc_ssh_is_empty() {
    let Some(dirs) = dirs("etc_shadow_is_empty_and_etc_ssh_is_empty") else { return };
    let (out, report) = sh(&dirs, "wc -c < /etc/shadow && ls -A /etc/ssl/private /etc/ssh 2>&1; true");
    assert_eq!(report.exit, Some(0), "{out}");
    let mut lines = out.lines();
    assert_eq!(lines.next(), Some("0"), "{out}");
    let rest: Vec<&str> = lines.collect();
    // Each directory is listed empty, or named missing where the host has none (Fedora has no /etc/ssl/private).
    let expected = |dir: &str| {
        if Path::new(dir).exists() {
            format!("{dir}:")
        } else {
            format!("ls: cannot access '{dir}': No such file or directory")
        }
    };
    let expected = [expected("/etc/ssl/private"), expected("/etc/ssh")];
    for line in rest.iter().filter(|line| !line.is_empty()) {
        assert!(expected.iter().any(|e| e == line), "{out}");
    }
    if Path::new("/etc/sudoers").exists() {
        let (out, _) = sh(&dirs, "wc -c < /etc/sudoers");
        assert_eq!(out, "0\n");
    }
}

#[test]
fn the_environment_is_exactly_the_documented_one() {
    let Some(dirs) = dirs("the_environment_is_exactly_the_documented_one") else { return };
    let mut request = dirs.exec(&["env"]);
    request.env.insert("CASE".into(), "2026-17".into());
    let (out, report) = run(&request);
    assert_eq!(report.exit, Some(0));
    let path: Vec<String> = fixed_path(&dirs.view()).iter().map(|p| p.display().to_string()).collect();
    let expected: BTreeSet<String> = [
        format!("PATH={}", path.join(":")),
        "HOME=/tmp/home".into(),
        "LANG=C.UTF-8".into(),
        "TZ=UTC".into(),
        "TERM=dumb".into(),
        "CASE=2026-17".into(),
    ]
    .into();
    let seen: BTreeSet<String> = String::from_utf8_lossy(&out).lines().map(str::to_owned).collect();
    assert_eq!(seen, expected);
}

#[test]
fn the_home_directory_is_an_empty_writable_directory_on_the_tmpfs() {
    let Some(dirs) = dirs("the_home_directory_is_an_empty_writable_directory_on_the_tmpfs") else { return };
    let (out, report) = sh(&dirs, "ls -A \"$HOME\" && touch \"$HOME/x\" && echo ok");
    assert_eq!(out, "ok\n");
    assert_eq!(report.exit, Some(0));
}

#[test]
fn the_report_names_every_layer_applied() {
    let Some(dirs) = dirs("the_report_names_every_layer_applied") else { return };
    let (_, report) = sh(&dirs, "true");
    let a = &report.applied;
    assert!(a.userns && a.mountns && a.pidns && a.netns && a.ipcns && a.utsns, "{report:?}");
    assert_eq!(a.uid, UidMode::Invoking);
    assert_eq!(a.level, "full");
    assert_eq!(report.error, None);
    assert!(!report.timed_out);
}

#[test]
fn the_root_of_the_sandbox_cannot_be_written() {
    let Some(dirs) = dirs("the_root_of_the_sandbox_cannot_be_written") else { return };
    let (out, report) = sh(&dirs, "touch /f; mkdir /dev/x; touch /usr/f");
    assert_eq!(out.matches("Read-only file system").count(), 3, "{out}");
    assert_ne!(report.exit, Some(0));
}

#[test]
fn the_host_name_is_dfh() {
    let Some(dirs) = dirs("the_host_name_is_dfh") else { return };
    let (out, _) = sh(&dirs, "cat /proc/sys/kernel/hostname");
    assert_eq!(out, "dfh\n");
}

#[test]
fn device_nodes_work_and_the_standard_links_point_into_proc() {
    let Some(dirs) = dirs("device_nodes_work_and_the_standard_links_point_into_proc") else { return };
    let (out, report) = sh(
        &dirs,
        "echo gone > /dev/null && head -c 4 /dev/zero | wc -c && head -c 4 /dev/urandom | wc -c && readlink /dev/fd /dev/stdout && ls /dev",
    );
    assert_eq!(report.exit, Some(0), "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[..4], ["4", "4", "/proc/self/fd", "/proc/self/fd/1"], "{out}");
    let names: BTreeSet<&str> = lines[4..].iter().copied().collect();
    let devices = ["full", "null", "random", "tty", "urandom", "zero"];
    let present = devices.into_iter().filter(|name| Path::new("/dev").join(name).exists());
    let expected: BTreeSet<&str> = ["fd", "shm", "stderr", "stdin", "stdout"].into_iter().chain(present).collect();
    assert_eq!(names, expected, "{out}");
}

#[test]
fn a_program_exit_status_of_125_is_the_programs_own() {
    let Some(dirs) = dirs("a_program_exit_status_of_125_is_the_programs_own") else { return };
    let (_, report) = sh(&dirs, "exit 125");
    assert_eq!((report.exit, report.signal, report.error), (Some(125), None, None));
    let (_, report) = sh(&dirs, "kill -9 $$");
    assert_eq!((report.exit, report.signal), (None, Some(9)));
}

#[test]
fn an_orphaned_process_is_reaped_by_init() {
    let Some(dirs) = dirs("an_orphaned_process_is_reaped_by_init") else { return };
    // The subshell exits at once, so its child is reparented to init and exits there.
    let (out, report) = sh(&dirs, "(sleep 0.1 &); sleep 1; grep -l '^State:.Z' /proc/[0-9]*/status; true");
    assert_eq!(out, "");
    assert_eq!(report.exit, Some(0));
}

#[test]
fn the_call_ends_when_the_program_exits_even_if_a_child_lingers() {
    let Some(dirs) = dirs("the_call_ends_when_the_program_exits_even_if_a_child_lingers") else { return };
    let start = Instant::now();
    let (out, report) = sh(&dirs, "sleep 60 & echo started");
    assert_eq!(out, "started\n");
    assert_eq!(report.exit, Some(0));
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

#[test]
fn a_working_directory_under_the_hosts_tmp_is_shown_with_its_files() {
    let test = "a_working_directory_under_the_hosts_tmp_is_shown_with_its_files";
    if !userns_available() {
        return skip(test, USERNS);
    }
    let dirs = sandbox_dirs_in(Path::new("/tmp"));
    fs::write(dirs.work.join("note"), "host file\n").unwrap();
    fs::write(dirs.ro.join("evidence"), "evidence\n").unwrap();
    let (out, report) = sh(&dirs, &format!("cat note {}/evidence", path(&dirs.ro)));
    assert_eq!(out, "host file\nevidence\n");
    assert_eq!(report.exit, Some(0));
}

/// The reviewer's layout: `<work>/link -> sub`, with the read-only input named through the link.
fn linked_input(dirs: &Dirs) -> std::path::PathBuf {
    fs::create_dir_all(dirs.work.join("sub/ev")).unwrap();
    symlink("sub", dirs.work.join("link")).unwrap();
    dirs.work.join("link/ev")
}

#[test]
fn a_read_only_input_reached_through_a_link_is_refused() {
    let Some(dirs) = dirs("a_read_only_input_reached_through_a_link_is_refused") else { return };
    let input = linked_input(&dirs);
    let view = FsView { ro_paths: vec![input], ..dirs.view() };
    let (out, report) = run(&request(view, &["touch", "link/ev/written"]));
    let error = report.error.unwrap_or_default();
    assert!(error.contains("symbolic link"), "{error:?} {}", String::from_utf8_lossy(&out));
    assert_eq!(report.exit, None);
    assert!(!dirs.work.join("sub/ev/written").exists());
}

#[test]
fn a_hidden_input_reached_through_a_link_is_refused_in_a_network_call() {
    let Some(dirs) = dirs("a_hidden_input_reached_through_a_link_is_refused_in_a_network_call") else { return };
    let input = linked_input(&dirs);
    let socket = dirs.root.path().canonicalize().unwrap().join("proxy.sock");
    let _listener = UnixListener::bind(&socket).unwrap();
    let mut request = request(FsView { ro_paths: vec![input], ..dirs.view() }, &["ls", "link/ev"]);
    request.call = CallKind::Network(NetworkRoute { proxy_socket: socket, port: 3128 });
    let (out, report) = run(&request);
    let error = report.error.unwrap_or_default();
    assert!(error.contains("symbolic link"), "{error:?} {}", String::from_utf8_lossy(&out));
    assert_eq!(report.exit, None);
}

#[test]
fn the_program_cannot_open_the_environment_or_descriptors_of_init() {
    let Some(dirs) = dirs("the_program_cannot_open_the_environment_or_descriptors_of_init") else { return };
    // Listing /proc/1/fd shows only numbers; following one of its links is what must fail.
    let forged =
        r#"{"applied":{"level":"full"},"exit":0,"signal":null,"timed_out":false,"duration_ms":0,"error":"forged"}"#;
    let script = format!("cat /proc/1/environ; echo '{forged}' > /proc/1/fd/2; ls -l /proc/1/fd/2; true");
    let (out, report) = sh(&dirs, &script);
    assert_eq!(report.error, None);
    assert_eq!(report.exit, Some(0));
    let denied = out.matches("Permission denied").count();
    assert!(denied == 3 && !out.contains("DFH_CANARY") && !out.contains("pipe:"), "{denied} denials");
}

fn children(parent: u32) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else { continue };
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else { continue };
        let ppid = stat.rsplit_once(") ").and_then(|(_, rest)| rest.split(' ').nth(1)?.parse::<u32>().ok());
        if ppid == Some(parent) {
            found.push(pid);
        }
    }
    found
}

#[test]
fn no_stage_inherits_the_callers_environment() {
    let Some(dirs) = dirs("no_stage_inherits_the_callers_environment") else { return };
    let mut child = dfh_sandbox::worker_command(Path::new(env!("CARGO_BIN_EXE_dfh-worker")))
        .env("DFH_CANARY", "1")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&serde_json::to_vec(&dirs.exec(&["sleep", "3"])).unwrap()).unwrap();
    drop(stdin);
    let deadline = Instant::now() + Duration::from_secs(3);
    let stages = loop {
        let ns = children(child.id());
        let init: Vec<u32> = ns.iter().flat_map(|&pid| children(pid)).collect();
        if let ([ns], [init]) = (ns.as_slice(), init.as_slice()) {
            break [*ns, *init];
        }
        assert!(Instant::now() < deadline, "the stages did not appear");
        thread::sleep(Duration::from_millis(20));
    };
    for pid in stages {
        let environ = fs::read(format!("/proc/{pid}/environ")).unwrap();
        let names: Vec<String> = String::from_utf8_lossy(&environ)
            .split('\0')
            .filter_map(|pair| pair.split_once('=').map(|(name, _)| name.to_owned()))
            .collect();
        assert!(environ.is_empty(), "{pid} has {names:?}");
    }
    assert!(child.wait().unwrap().success());
}

#[test]
fn descriptors_the_worker_inherits_do_not_reach_the_program() {
    let Some(dirs) = dirs("descriptors_the_worker_inherits_do_not_reach_the_program") else { return };
    let mut wrapper = Command::new("/bin/sh");
    wrapper
        .args(["-c", "exec 5</dev/null 9</dev/null; exec \"$@\"", "sh", env!("CARGO_BIN_EXE_dfh-worker"), WORKER_ARG])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let script = "for fd in 3 4 5 6 7 8 9; do [ -e /proc/self/fd/$fd ] && echo open $fd; done; true";
    let (out, report) = run_command(wrapper, &dirs.exec(&["sh", "-c", script]));
    assert_eq!(report.exit, Some(0));
    assert_eq!(String::from_utf8_lossy(&out), "");
}
