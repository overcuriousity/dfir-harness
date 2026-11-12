//! The flat stage: a call in the host's namespaces, at the degraded level, or at the level `off`.
//!
//! It is the launcher's child and stays in the worker's process group, so that the harness's abort (`SIGKILL` to
//! the group) reaches the program; the launcher kills whatever of the call is left when it ends. At the degraded
//! level Landlock carries what it can of the planned view, on the host's real paths, and seccomp, the limits,
//! `no_new_privs` and the capability drop are those of the full level. What the view needed and Landlock cannot
//! express is named in `missing`. The host's `/tmp` and `/dev/shm` get no rule: anything may lie there, inputs of
//! the view among them. The call's home and temporary directories are in the launcher's private directory
//! instead, and `TMPDIR` names the latter. At the level `off` only the clean environment, the private directories
//! and the launcher's timeout remain.

use std::path::Path;
use std::process::ExitCode;

use nix::sys::prctl::{set_dumpable, set_no_new_privs, set_pdeathsig};
use nix::sys::signal::Signal;
use nix::unistd::getppid;

use super::init::{drop_held_capabilities, enter_workdir, restrict, run_tool};
use super::relay::Relay;
use super::{
    DEGRADED, OFF, PRIVATE_DIRS, close_inherited_fds, nothing_applied, read_request, read_stdin, write_report,
};
use crate::error::{Result, SandboxError, sys};
use crate::protocol::{Applied, CallKind, FsView, LevelRequest, NetEnforcement, NetworkRoute, UidMode, WorkerReport};
use crate::view::{Mount, MountSource, plan_mounts};

use crate::protocol::missing::{
    CREDENTIAL_MASKING, DESTINATION_ADDRESS, FRESH_PROC, FRESH_TMP, HIDDEN_HARNESS_FILES, INPUTS_HIDDEN,
    NETWORK_NAMESPACE, PROCESS_ISOLATION, RO_INSIDE,
};
/// The first Landlock ABI that restricts TCP connections.
const LANDLOCK_TCP_ABI: u8 = 4;
/// The first that scopes signals and abstract Unix sockets to the call.
const LANDLOCK_SCOPE_ABI: u8 = 6;
/// The first that restricts connecting to a Unix socket by its path.
const LANDLOCK_UNIX_ABI: u8 = 9;

/// `launcher` is the pid of the parent this stage must die with; `private` is the directory it made for the call.
pub(super) fn run(launcher: &str, private: &Path) -> ExitCode {
    close_inherited_fds();
    let mut report = WorkerReport { applied: nothing_applied(), ..WorkerReport::default() };
    if let Err(error) = sandbox_and_run(launcher, private, &mut report) {
        report.error = Some(error.to_string());
    }
    write_report(&report)
}

fn sandbox_and_run(launcher: &str, private: &Path, report: &mut WorkerReport) -> Result<()> {
    set_pdeathsig(Signal::SIGKILL).map_err(sys("ask to end with the launcher"))?;
    // The launcher may have ended before the request above took effect.
    if getppid().to_string() != launcher {
        return Err(SandboxError::Orphaned("flat stage"));
    }
    let request = read_request(&read_stdin()?)?;
    if request.level == LevelRequest::Off {
        report.applied = Applied { level: OFF.into(), ..Applied::default() };
        if let CallKind::Network(route) = &request.call {
            start_relay(route)?;
            report.applied.net = NetEnforcement::ProxyEnvOnly;
        }
    } else {
        report.applied = Applied { level: DEGRADED.into(), uid: UidMode::Invoking, ..Applied::default() };
        let mut plan = plan_mounts(&request.view, &request.call);
        report.applied.missing.extend(unexpressed(&plan, &request.view, &request.call).into_iter().map(String::from));
        // In place of the host's /tmp, for Landlock only.
        let exec = request.view.tmp_exec;
        plan.push(Mount { source: MountSource::Bind(private.into()), target: private.into(), read_only: false, exec });
        drop_held_capabilities()?;
        set_no_new_privs().map_err(sys("set no_new_privs"))?;
        // Before Landlock, whose rule set lets the program bind no port, and whose restriction, like seccomp's,
        // does not reach the relay's threads started before it.
        if let CallKind::Network(route) = &request.call {
            start_relay(route)?;
        }
        restrict(&request, &plan, &mut report.applied, false)?;
        network(&request.call, &mut report.applied);
    }
    // Also at the level `off`: the program runs as this user, and could otherwise open this stage's report pipe
    // through /proc. A process that is not dumpable is open only to one that holds CAP_SYS_PTRACE.
    set_dumpable(false).map_err(sys("hide the flat stage from the program"))?;
    enter_workdir(&request)?;
    write_report(report);
    let [home, tmp] = PRIVATE_DIRS.map(|dir| private.join(dir));
    run_tool(&request, &home, Some(&tmp), report)
}

/// Listens on the host's loopback and connects to the socket at its real path. Any other process of the host can
/// reach that port as well, as it can the socket itself; the proxy applies its policy to every connection all the
/// same.
fn start_relay(route: &NetworkRoute) -> Result<()> {
    Relay::bind(route.port, route.proxy_socket.clone())?.start()
}

/// What the planned view needs and Landlock cannot give on the host's paths. `/tmp` and `/proc` are the host's.
/// A mask is a rule that takes access away, which Landlock has none of. For the same reason a read-only input
/// inside a writable bind (the working directory) stays writable there, and in a network call any input that a
/// network call's plan masks lies under the rule of the bind that would show it (read-only `/opt` as much as the
/// working directory), so it stays visible. `/tmp` and `/dev/shm` get no rule at all, so an input there is
/// reached through its own.
fn unexpressed(plan: &[Mount], view: &FsView, call: &CallKind) -> Vec<&'static str> {
    let input = |path: &Path| view.ro_paths.iter().chain(&view.outputs_dir).any(|p| p == path);
    let harness = |path: &Path| view.masked.iter().any(|p| p == path);
    let writable = |mount: &Mount| !mount.read_only && matches!(mount.source, MountSource::Bind(_));
    let masks: Vec<&Path> =
        plan.iter().filter(|mount| mount.source == MountSource::Empty).map(|mount| mount.target.as_path()).collect();
    let mut missing = vec![FRESH_TMP, FRESH_PROC];
    if masks.iter().any(|&path| !input(path) && !harness(path)) {
        missing.push(CREDENTIAL_MASKING);
    }
    if masks.iter().any(|&path| harness(path)) {
        missing.push(HIDDEN_HARNESS_FILES);
    }
    let exposed = plan.iter().filter(|mount| input(&mount.target)).any(|inner| {
        plan.iter()
            .any(|outer| writable(outer) && outer.target != inner.target && inner.target.starts_with(&outer.target))
    });
    if exposed {
        missing.push(RO_INSIDE);
    }
    // A bind on the very path of the mask counts too: Landlock keeps the bind's rule under the mask.
    let bound = |mount: &Mount| matches!(mount.source, MountSource::Bind(_));
    let reachable = plan
        .iter()
        .filter(|mount| mount.source == MountSource::Empty && input(&mount.target))
        .any(|inner| plan.iter().any(|outer| bound(outer) && inner.target.starts_with(&outer.target)));
    if matches!(call, CallKind::Network(_)) && reachable {
        missing.push(INPUTS_HIDDEN);
    }
    missing
}

/// Without a network namespace a network call is held to the proxy port by Landlock where the kernel can
/// (spec 5.5), and otherwise only by the proxy variables. Landlock holds TCP only, so it takes seccomp's ban on
/// every other internet socket as well, and it looks at the port only: any address of the host at the proxy port
/// is reachable, whatever listens there. An analysis call keeps `AF_UNIX` (spec 5.4), so it stays
/// apart from the user's other programs only while Landlock scopes abstract sockets and restricts connecting to
/// socket files outside the view, and has the host's whole network without seccomp. Without a PID namespace only
/// Landlock's signal scope keeps the call from signalling the user's other processes, the harness among them.
fn network(call: &CallKind, applied: &mut Applied) {
    let abi = applied.landlock_abi.unwrap_or(0);
    match call {
        CallKind::Network(_) => {
            applied.missing.push(NETWORK_NAMESPACE.into());
            applied.net = if abi >= LANDLOCK_TCP_ABI && applied.seccomp {
                applied.missing.push(DESTINATION_ADDRESS.into());
                NetEnforcement::LandlockPort
            } else {
                NetEnforcement::ProxyEnvOnly
            };
        }
        CallKind::Analysis if !applied.seccomp || abi < LANDLOCK_UNIX_ABI => {
            applied.missing.push(NETWORK_NAMESPACE.into());
        }
        CallKind::Analysis => {}
    }
    if abi < LANDLOCK_SCOPE_ABI {
        applied.missing.push(PROCESS_ISOLATION.into());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn view(ro_paths: &[&str]) -> FsView {
        FsView {
            workdir: "/w".into(),
            ro_paths: ro_paths.iter().map(PathBuf::from).collect(),
            tools_dir: "/t".into(),
            outputs_dir: Some("/o".into()),
            system_paths: vec!["/usr".into()],
            tmp_exec: false,
            masked: vec![],
        }
    }

    fn mask(target: &str) -> Mount {
        Mount { source: MountSource::Empty, target: target.into(), read_only: true, exec: false }
    }

    #[test]
    fn a_fresh_tmp_and_proc_are_always_missing_and_nothing_else_for_a_plain_view() {
        let view = view(&["/e"]);
        assert_eq!(
            unexpressed(&plan_mounts(&view, &CallKind::Analysis), &view, &CallKind::Analysis),
            [FRESH_TMP, FRESH_PROC]
        );
    }

    #[test]
    fn a_read_only_input_inside_the_working_directory_is_missing_but_one_in_tmp_is_not() {
        let missing = |inside: &str| {
            let view = view(&["/e", inside]);
            unexpressed(&plan_mounts(&view, &CallKind::Analysis), &view, &CallKind::Analysis).contains(&RO_INSIDE)
        };
        assert!(missing("/w/in"));
        assert!(!missing("/tmp/in") && !missing("/dev/shm/in"));
        let route = CallKind::Network(NetworkRoute { proxy_socket: "/p.sock".into(), port: 3128 });
        let view = view(&["/w/in"]);
        assert!(unexpressed(&plan_mounts(&view, &route), &view, &route).contains(&RO_INSIDE));
    }

    #[test]
    fn a_credential_mask_is_missing_but_a_masked_input_is_not_a_credential() {
        let view = view(&["/w/in"]);
        let mut plan = plan_mounts(&view, &CallKind::Analysis);
        assert!(!unexpressed(&plan, &view, &CallKind::Analysis).contains(&CREDENTIAL_MASKING));
        plan.push(mask("/w/in"));
        assert!(!unexpressed(&plan, &view, &CallKind::Analysis).contains(&CREDENTIAL_MASKING));
        plan.push(mask("/etc/shadow"));
        assert!(unexpressed(&plan, &view, &CallKind::Analysis).contains(&CREDENTIAL_MASKING));
    }

    #[test]
    fn a_masked_harness_file_inside_the_view_is_missing_and_is_not_a_credential() {
        let view = FsView { masked: vec!["/w/.config".into(), "/home/u/.local".into()], ..view(&[]) };
        let missing = unexpressed(&plan_mounts(&view, &CallKind::Analysis), &view, &CallKind::Analysis);
        assert_eq!(missing, [FRESH_TMP, FRESH_PROC, HIDDEN_HARNESS_FILES]);
        let outside = FsView { masked: vec!["/home/u/.local".into()], ..view };
        assert!(
            !unexpressed(&plan_mounts(&outside, &CallKind::Analysis), &outside, &CallKind::Analysis)
                .contains(&HIDDEN_HARNESS_FILES)
        );
    }

    #[test]
    fn an_input_under_any_rule_of_a_network_call_is_named_as_reachable() {
        let route = CallKind::Network(NetworkRoute { proxy_socket: "/p.sock".into(), port: 3128 });
        let reachable = |ro: &str, call: &CallKind| {
            let view = view(&[ro]);
            unexpressed(&plan_mounts(&view, call), &view, call).contains(&INPUTS_HIDDEN)
        };
        assert!(reachable("/usr/evidence", &route));
        assert!(reachable("/w/evidence", &route));
        assert!(!reachable("/e", &route), "an input outside every rule is out of reach");
        assert!(!reachable("/usr/evidence", &CallKind::Analysis));
    }

    #[test]
    fn an_input_equal_to_a_bound_path_is_named_as_reachable_in_a_network_call() {
        let route = CallKind::Network(NetworkRoute { proxy_socket: "/p.sock".into(), port: 3128 });
        for ro in ["/usr", "/t"] {
            let view = view(&[ro]);
            assert!(unexpressed(&plan_mounts(&view, &route), &view, &route).contains(&INPUTS_HIDDEN), "{ro}");
        }
    }

    fn after(call: &CallKind, applied: Applied) -> Applied {
        let mut applied = applied;
        network(call, &mut applied);
        applied
    }

    #[test]
    fn an_analysis_call_is_apart_from_the_hosts_sockets_only_with_seccomp_and_landlock_9() {
        let full = Applied { seccomp: true, landlock_abi: Some(9), ..Applied::default() };
        assert!(after(&CallKind::Analysis, full.clone()).missing.is_empty());
        for lacking in [Applied { seccomp: false, ..full.clone() }, Applied { landlock_abi: Some(8), ..full }] {
            assert_eq!(after(&CallKind::Analysis, lacking).missing, [NETWORK_NAMESPACE]);
        }
    }

    #[test]
    fn without_landlock_6_the_call_is_not_isolated_from_the_users_processes() {
        let scoped = Applied { seccomp: true, landlock_abi: Some(6), ..Applied::default() };
        assert!(!after(&CallKind::Analysis, scoped).missing.contains(&PROCESS_ISOLATION.to_owned()));
        for abi in [None, Some(5)] {
            let unscoped = Applied { seccomp: true, landlock_abi: abi, ..Applied::default() };
            assert_eq!(after(&CallKind::Analysis, unscoped).missing, [NETWORK_NAMESPACE, PROCESS_ISOLATION]);
        }
    }

    #[test]
    fn a_network_call_is_held_to_its_port_by_landlock_4_with_seccomp_and_otherwise_by_the_variables_only() {
        let route = CallKind::Network(NetworkRoute { proxy_socket: "/p.sock".into(), port: 3128 });
        let applied = after(&route, Applied { landlock_abi: Some(6), seccomp: true, ..Applied::default() });
        assert_eq!(
            (applied.net, applied.missing.as_slice()),
            (NetEnforcement::LandlockPort, &[NETWORK_NAMESPACE.into(), DESTINATION_ADDRESS.into()][..])
        );
        for lacking in [
            Applied { landlock_abi: Some(3), seccomp: true, ..Applied::default() },
            Applied { landlock_abi: Some(6), seccomp: false, ..Applied::default() },
        ] {
            assert_eq!(after(&route, lacking).net, NetEnforcement::ProxyEnvOnly);
        }
    }
}
