use std::fs;
use std::process::{ExitCode, Stdio};

use nix::errno::Errno;
use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use nix::sys::prctl::set_pdeathsig;
use nix::sys::signal::Signal;
use nix::unistd::{Gid, Uid, getegid, geteuid, getppid};

use super::init::namespaced;
use super::{
    USERNS_APPARMOR, USERNS_MISSING, failed, next_stage, nothing_applied, relay_report, settle, test_denied,
    write_report,
};
use crate::error::{Result, SandboxError, io, refused, sys};
use crate::protocol::WorkerReport;

/// Exits 0 when this process may create a user namespace, map its ids and mount in it. A kernel can allow the
/// `unshare` and still give the namespace no capabilities (Ubuntu's AppArmor userns restriction), so all three run.
pub(super) fn probe() -> ExitCode {
    let (uid, gid) = (geteuid(), getegid());
    let usable = unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS).is_ok()
        && write_id_maps(&format!("0 {uid} 1"), &format!("0 {gid} 1")).is_ok()
        && mount(None::<&str>, "/", None::<&str>, MsFlags::MS_REC | MsFlags::MS_PRIVATE, None::<&str>).is_ok();
    if usable { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// Creates the namespaces, becomes uid 0 in them and starts init, which the new PID namespace makes PID 1.
/// `launcher` is the pid of the parent this stage must die with.
pub(super) fn run(launcher: &str) -> ExitCode {
    let report = match create_namespaces(launcher) {
        Ok((uid, gid)) => start_init(uid, gid),
        Err(error) => failed(nothing_applied(), &error),
    };
    write_report(&report)
}

/// Returns the ids this stage had on the host, which init maps back to.
fn create_namespaces(launcher: &str) -> Result<(Uid, Gid)> {
    set_pdeathsig(Signal::SIGKILL).map_err(sys("ask to end with the launcher"))?;
    // The launcher may have ended before the request above took effect.
    if getppid().to_string() != launcher {
        return Err(SandboxError::Orphaned("namespace stage"));
    }
    // The kernel lets an unprivileged process map exactly its effective ids.
    let (uid, gid) = (geteuid(), getegid());
    let created = if test_denied("userns") {
        Err(Errno::EPERM)
    } else {
        unshare(
            CloneFlags::CLONE_NEWUSER
                | CloneFlags::CLONE_NEWNS
                | CloneFlags::CLONE_NEWPID
                | CloneFlags::CLONE_NEWNET
                | CloneFlags::CLONE_NEWIPC
                | CloneFlags::CLONE_NEWUTS,
        )
    };
    created.map_err(sys("create the namespaces")).map_err(refused(USERNS_MISSING))?;
    // A namespace that was created but whose ids cannot be mapped has no capabilities: AppArmor's restriction.
    write_id_maps(&format!("0 {uid} 1"), &format!("0 {gid} 1")).map_err(refused(USERNS_APPARMOR))?;
    Ok((uid, gid))
}

/// Init reads the request from the stdin it inherits from this stage. Its lines go to the launcher as they arrive.
fn start_init(uid: Uid, gid: Gid) -> WorkerReport {
    let run = || -> Result<WorkerReport> {
        let mut child = next_stage(&["init", &uid.to_string(), &gid.to_string()])
            .stdin(Stdio::inherit())
            .spawn()
            .map_err(io("start init in the new PID namespace"))?;
        let report = relay_report(&mut child, true)?;
        let status = child.wait().map_err(io("wait for init"))?;
        Ok(settle(report, status, "init", namespaced()))
    };
    run().unwrap_or_else(|error| failed(namespaced(), &error))
}

/// Maps one id each; `setgroups` must be denied first or an unprivileged process may not write `gid_map`.
pub(super) fn write_id_maps(uid_map: &str, gid_map: &str) -> Result<()> {
    fs::write("/proc/self/setgroups", "deny").map_err(io("deny setgroups in the user namespace"))?;
    fs::write("/proc/self/uid_map", uid_map).map_err(io(format!("write uid_map `{uid_map}`")))?;
    fs::write("/proc/self/gid_map", gid_map).map_err(io(format!("write gid_map `{gid_map}`")))?;
    Ok(())
}
