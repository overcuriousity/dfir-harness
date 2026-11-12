use std::fs;
use std::process::ExitCode;

use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use nix::unistd::{getegid, geteuid};

use super::{Proof, exit_code, next_stage};
use crate::error::{Result, io, sys};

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
pub(super) fn run(proof: Proof) -> Result<ExitCode> {
    // The kernel lets an unprivileged process map exactly its effective ids.
    let (uid, gid) = (geteuid(), getegid());
    unshare(
        CloneFlags::CLONE_NEWUSER
            | CloneFlags::CLONE_NEWNS
            | CloneFlags::CLONE_NEWPID
            | CloneFlags::CLONE_NEWNET
            | CloneFlags::CLONE_NEWIPC
            | CloneFlags::CLONE_NEWUTS,
    )
    .map_err(sys("create the namespaces"))?;
    write_id_maps(&format!("0 {uid} 1"), &format!("0 {gid} 1"))?;
    let status = next_stage(&["init", proof.name(), &uid.to_string(), &gid.to_string()])
        .status()
        .map_err(io("start init in the new PID namespace"))?;
    Ok(exit_code(status))
}

/// Maps one id each; `setgroups` must be denied first or an unprivileged process may not write `gid_map`.
pub(super) fn write_id_maps(uid_map: &str, gid_map: &str) -> Result<()> {
    fs::write("/proc/self/setgroups", "deny").map_err(io("deny setgroups in the user namespace"))?;
    fs::write("/proc/self/uid_map", uid_map).map_err(io(format!("write uid_map `{uid_map}`")))?;
    fs::write("/proc/self/gid_map", gid_map).map_err(io(format!("write gid_map `{gid_map}`")))?;
    Ok(())
}
