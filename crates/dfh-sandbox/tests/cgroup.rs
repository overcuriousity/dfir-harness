#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use common::{host_python3, skip};
use dfh_sandbox::Limits;
use dfh_sandbox::cgroup::{self, CallGroup, Delegation};

const DELEGATED: &str = "delegated cgroup v2";

fn delegation(test: &str) -> Option<Delegation> {
    let delegation = cgroup::detect();
    if delegation.is_none() {
        skip(test, DELEGATED);
    }
    delegation
}

fn limits() -> Limits {
    Limits { memory_mb: 64, pids: 8, timeout_s: 5, cgroup: None }
}

fn read(path: impl AsRef<Path>) -> String {
    fs::read_to_string(path).unwrap()
}

fn members(group: &CallGroup) -> usize {
    read(group.path().join("cgroup.procs")).lines().count()
}

/// Starts a program that waits for one line on stdin, so that it can join the group before it does anything.
fn waiting(program: impl AsRef<Path>, args: &[&str]) -> Child {
    Command::new(program.as_ref()).args(args).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap()
}

fn join(group: &CallGroup, child: &Child) {
    fs::write(group.path().join("cgroup.procs"), child.id().to_string()).unwrap();
}

fn release(child: &mut Child) {
    child.stdin.take().unwrap().write_all(b"\n").unwrap();
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting until {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_call_group_limits_memory_and_processes() {
    let Some(delegation) = delegation("a_call_group_limits_memory_and_processes") else { return };
    let group = delegation.call_group("limits", &limits()).unwrap();
    assert_eq!(read(group.path().join("memory.max")).trim(), (64u64 << 20).to_string());
    assert_eq!(read(group.path().join("pids.max")).trim(), "8");
    assert_eq!(read(group.path().join("memory.swap.max")).trim(), "0");
}

#[test]
fn a_process_in_the_group_that_allocates_past_the_limit_is_killed() {
    const NAME: &str = "a_process_in_the_group_that_allocates_past_the_limit_is_killed";
    let Some(delegation) = delegation(NAME) else { return };
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let group = delegation.call_group("memory", &limits()).unwrap();
    let mut child = waiting(python3, &["-c", "import sys\nsys.stdin.readline()\nblob = b'x' * (256 << 20)\n"]);
    join(&group, &child);
    release(&mut child);
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "{status}");
}

#[test]
fn killing_the_group_kills_every_process_in_it() {
    let Some(delegation) = delegation("killing_the_group_kills_every_process_in_it") else { return };
    let group = delegation.call_group("kill", &limits()).unwrap();
    let mut child = waiting("/bin/sh", &["-c", "read -r line; sleep 60 & sleep 60 & wait"]);
    join(&group, &child);
    release(&mut child);
    wait_until("the shell and both sleeps are in the group", || members(&group) == 3);
    group.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "{status}");
    wait_until("the group is empty", || members(&group) == 0);
}

#[test]
fn the_group_directory_is_removed_when_the_call_ends() {
    let Some(delegation) = delegation("the_group_directory_is_removed_when_the_call_ends") else { return };
    let group = delegation.call_group("removed", &limits()).unwrap();
    let path = group.path().to_path_buf();
    let mut child = Command::new("sleep").arg("60").stdout(Stdio::null()).spawn().unwrap();
    join(&group, &child);
    drop(group);
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "{status}");
    assert!(!path.exists(), "{} is still there", path.display());
}

#[test]
fn without_a_delegated_subtree_detection_returns_none() {
    const NAME: &str = "without_a_delegated_subtree_detection_returns_none";
    let own = read("/proc/self/cgroup");
    let unified = own.lines().count() == 1 && own.starts_with("0::");
    let detected = cgroup::detect();
    if unified && detected.is_some() {
        return skip(NAME, "a host without a delegated cgroup v2 subtree");
    }
    assert_eq!(detected, None, "{own}");
}
