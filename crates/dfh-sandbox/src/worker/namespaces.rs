use std::fs;
use std::process::ExitCode;

use nix::sched::{CloneFlags, unshare};
use nix::unistd::{getgid, getuid};

use super::{Proof, exit_code, next_stage};
use crate::error::{Result, io, sys};

/// Exits 0 when this process may create a user namespace.
pub(super) fn probe() -> ExitCode {
    match unshare(CloneFlags::CLONE_NEWUSER) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// Creates the namespaces, becomes uid 0 in them and starts init, which the new PID namespace makes PID 1.
pub(super) fn run(proof: Proof) -> Result<ExitCode> {
    let (uid, gid) = (getuid(), getgid());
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
