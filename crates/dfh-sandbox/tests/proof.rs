#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{skip, userns_available, worker};

#[test]
fn a_program_runs_as_the_invoking_user_inside_a_fresh_root() {
    if !userns_available() {
        return skip("a_program_runs_as_the_invoking_user_inside_a_fresh_root", "user namespaces");
    }
    let out = worker().arg("proof").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains(&format!("uid={}", nix::unistd::getuid())), "{text}");
    assert_eq!(text.lines().filter(|l| ["usr", "proc"].contains(l)).count(), 2, "{text}");
    assert!(!text.lines().any(|l| l == "home" || l == "root" || l == "etc"), "{text}");
}

#[test]
fn the_program_is_pid_2_under_an_init_that_is_pid_1() {
    if !userns_available() {
        return skip("the_program_is_pid_2_under_an_init_that_is_pid_1", "user namespaces");
    }
    let out = worker().arg("proof-pid").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.lines().any(|l| l == "Pid:\t2"), "{text}");
    assert!(text.lines().any(|l| l == "PPid:\t1"), "{text}");
}

#[test]
fn the_program_runs_with_no_capabilities_and_an_empty_bounding_set() {
    if !userns_available() {
        return skip("the_program_runs_with_no_capabilities_and_an_empty_bounding_set", "user namespaces");
    }
    let out = worker().arg("proof-pid").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.lines().any(|l| l == "CapEff:\t0000000000000000"), "{text}");
    assert!(text.lines().any(|l| l == "CapBnd:\t0000000000000000"), "{text}");
}

fn host_python3() -> Option<std::path::PathBuf> {
    ["/usr/bin/python3", "/usr/local/bin/python3"].iter().map(std::path::PathBuf::from).find(|p| p.exists())
}

#[test]
fn loopback_is_up_inside_the_network_namespace() {
    const NAME: &str = "loopback_is_up_inside_the_network_namespace";
    if !userns_available() {
        return skip(NAME, "user namespaces");
    }
    if host_python3().is_none() {
        return skip(NAME, "python3");
    }
    let out = worker().arg("proof-lo").output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "x\n");
}

#[test]
fn the_network_namespace_has_no_other_interface() {
    if !userns_available() {
        return skip("the_network_namespace_has_no_other_interface", "user namespaces");
    }
    let out = worker().arg("proof-netdev").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let names: Vec<&str> = text.lines().skip(2).filter_map(|l| l.split(':').next()).map(str::trim).collect();
    assert_eq!(names, ["lo"], "{text}");
}
