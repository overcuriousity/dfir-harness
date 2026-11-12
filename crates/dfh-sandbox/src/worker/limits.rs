//! Resource limits of a call without a cgroup, and the launcher's join of a call group.

use std::fs;
use std::path::Path;

use nix::sys::resource::{Resource, setrlimit};

use crate::error::{Result, io, sys};
use crate::protocol::Limits;

/// The uid map of the initial user namespace: every id maps to itself.
const INITIAL_UID_MAP: &str = "0 0 4294967295";

/// No core dumps, ever. Address space and process count only when the request carries no cgroup, which bounds
/// them better. `RLIMIT_NPROC` counts the processes of a uid in its user namespace; outside one it would count
/// the user's other processes as well, so it is set only inside one. Returns whether the process count is limited.
pub(crate) fn apply_rlimits(limits: &Limits) -> Result<bool> {
    setrlimit(Resource::RLIMIT_CORE, 0, 0).map_err(sys("disable core dumps"))?;
    if limits.cgroup.is_some() {
        return Ok(true);
    }
    let bytes = limits.memory_mb.saturating_mul(1 << 20);
    setrlimit(Resource::RLIMIT_AS, bytes, bytes).map_err(sys("limit the address space"))?;
    if !in_user_namespace() {
        return Ok(false);
    }
    setrlimit(Resource::RLIMIT_NPROC, limits.pids, limits.pids).map_err(sys("limit the number of processes"))?;
    Ok(true)
}

fn in_user_namespace() -> bool {
    fs::read_to_string("/proc/self/uid_map")
        .is_ok_and(|map| map.split_whitespace().collect::<Vec<_>>().join(" ") != INITIAL_UID_MAP)
}

/// Moves the calling process into `group`; everything it starts afterwards is born there.
pub(crate) fn join_cgroup(group: &Path) -> Result<()> {
    let procs = group.join("cgroup.procs");
    fs::write(&procs, std::process::id().to_string()).map_err(io(format!("join the call group {}", group.display())))
}
