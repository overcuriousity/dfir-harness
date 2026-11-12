#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::os::unix::net::UnixListener;
use std::path::Component;

use common::{SYSTEM_PATHS, host_python3, run, sandbox_dirs, skip, userns_available};
use dfh_sandbox::{CallKind, NetworkRoute};

/// Binds 127.0.0.1, connects to itself, sends one byte and prints what arrives.
const LOOPBACK_SCRIPT: &str = "import socket\n\
s = socket.socket()\n\
s.bind(('127.0.0.1', 0))\n\
s.listen(1)\n\
c = socket.create_connection(s.getsockname())\n\
a, _ = s.accept()\n\
c.sendall(b'x')\n\
print(a.recv(1).decode())\n";

fn output(argv: &[&str]) -> String {
    let dirs = sandbox_dirs();
    let (out, report) = run(&dirs.exec(argv));
    assert_eq!((report.exit, &report.error), (Some(0), &None), "{}", String::from_utf8_lossy(&out));
    String::from_utf8(out).unwrap()
}

#[test]
fn a_program_runs_as_the_invoking_user_inside_a_fresh_root() {
    if !userns_available() {
        return skip("a_program_runs_as_the_invoking_user_inside_a_fresh_root", "user namespaces");
    }
    let id = output(&["id"]);
    assert!(id.starts_with(&format!("uid={}(", nix::unistd::geteuid())), "{id}");
    let dirs = sandbox_dirs();
    let towards = dirs.work.components().find_map(|c| match c {
        Component::Normal(name) => Some(name.to_str().unwrap().to_owned()),
        _ => None,
    });
    let (out, _) = run(&dirs.exec(&["ls", "/"]));
    let seen: BTreeSet<String> = String::from_utf8(out).unwrap().lines().map(str::to_owned).collect();
    let mut allowed: BTreeSet<String> =
        SYSTEM_PATHS.iter().map(|p| p.trim_start_matches('/').to_owned()).chain(towards).collect();
    allowed.extend(["proc", "dev", "tmp"].map(String::from));
    assert!(seen.is_subset(&allowed), "{seen:?} not within {allowed:?}");
    assert!(["usr", "proc", "dev", "tmp"].iter().all(|name| seen.contains(*name)), "{seen:?}");
}

#[test]
fn the_program_is_pid_2_under_an_init_that_is_pid_1() {
    if !userns_available() {
        return skip("the_program_is_pid_2_under_an_init_that_is_pid_1", "user namespaces");
    }
    let text = output(&["cat", "/proc/self/status"]);
    assert!(text.lines().any(|l| l == "Pid:\t2"), "{text}");
    assert!(text.lines().any(|l| l == "PPid:\t1"), "{text}");
}

#[test]
fn the_program_runs_with_no_capabilities_and_an_empty_bounding_set() {
    if !userns_available() {
        return skip("the_program_runs_with_no_capabilities_and_an_empty_bounding_set", "user namespaces");
    }
    let text = output(&["cat", "/proc/self/status"]);
    assert!(text.lines().any(|l| l == "CapEff:\t0000000000000000"), "{text}");
    assert!(text.lines().any(|l| l == "CapBnd:\t0000000000000000"), "{text}");
}

#[test]
fn loopback_is_up_inside_the_network_namespace() {
    const NAME: &str = "loopback_is_up_inside_the_network_namespace";
    if !userns_available() {
        return skip(NAME, "user namespaces");
    }
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    // A network call: an analysis call may open no internet socket at all.
    let dirs = sandbox_dirs();
    let socket = dirs.root.path().canonicalize().unwrap().join("proxy.sock");
    let _listener = UnixListener::bind(&socket).unwrap();
    let mut request = dirs.exec(&[python3.to_str().unwrap(), "-c", LOOPBACK_SCRIPT]);
    request.call = CallKind::Network(NetworkRoute { proxy_socket: socket, port: 3128 });
    let (out, report) = run(&request);
    assert_eq!((report.exit, &report.error), (Some(0), &None), "{}", String::from_utf8_lossy(&out));
    assert_eq!(String::from_utf8(out).unwrap(), "x\n");
}

#[test]
fn the_network_namespace_has_no_other_interface() {
    if !userns_available() {
        return skip("the_network_namespace_has_no_other_interface", "user namespaces");
    }
    let text = output(&["cat", "/proc/net/dev"]);
    let names: Vec<&str> = text.lines().skip(2).filter_map(|l| l.split(':').next()).map(str::trim).collect();
    assert_eq!(names, ["lo"], "{text}");
}
