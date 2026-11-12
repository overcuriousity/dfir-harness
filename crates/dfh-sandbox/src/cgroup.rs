//! cgroup v2 call groups in a subtree delegated to the harness.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process;
use std::thread;
use std::time::Duration;

use nix::unistd::{AccessFlags, access};

use crate::error::{Result, SandboxError, io};
use crate::protocol::Limits;

const ROOT: &str = "/sys/fs/cgroup";
/// The leaf the harness process itself moves into, so that the delegated directory has no member processes.
const LEAF: &str = "harness";
const REMOVE_ATTEMPTS: u32 = 100;
const REMOVE_PAUSE: Duration = Duration::from_millis(10);

/// A writable cgroup v2 directory that enables the memory and pids controllers for its children.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    dir: PathBuf,
}

/// The cgroup of one call. Dropping it kills every process in it and removes the directory.
#[derive(Debug)]
pub struct CallGroup {
    path: PathBuf,
}

/// Finds a delegated cgroup v2 subtree and moves the calling process into its leaf `harness`.
///
/// Returns `None` on cgroup v1 or hybrid hosts, when the own cgroup is not writable, when it lacks the memory or
/// pids controller, or when any step fails; nothing is undone in that case.
pub fn detect() -> Option<Delegation> {
    let own = fs::read_to_string("/proc/self/cgroup").ok()?;
    let mut lines = own.lines();
    let path = lines.next()?.strip_prefix("0::")?;
    if lines.next().is_some() {
        return None;
    }
    let mut dir = Path::new(ROOT).join(path.trim_start_matches('/'));
    // A second call in the same process finds it already in the leaf.
    if dir.file_name() == Some(OsStr::new(LEAF)) {
        dir.pop();
    }
    access(&dir, AccessFlags::W_OK).ok()?;
    let controllers = fs::read_to_string(dir.join("cgroup.controllers")).ok()?;
    if !["memory", "pids"].iter().all(|wanted| controllers.split_whitespace().any(|c| c == *wanted)) {
        return None;
    }
    let leaf = dir.join(LEAF);
    match fs::create_dir(&leaf) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    fs::write(leaf.join("cgroup.procs"), process::id().to_string()).ok()?;
    fs::write(dir.join("cgroup.subtree_control"), "+memory +pids").ok()?;
    Some(Delegation { dir })
}

impl Delegation {
    /// Creates `call-<name>` with the memory, swap and process limits of `limits`.
    pub fn call_group(&self, name: &str, limits: &Limits) -> Result<CallGroup> {
        let mut components = Path::new(name).components();
        if !matches!((components.next(), components.next()), (Some(Component::Normal(_)), None)) {
            return Err(SandboxError::CallGroupName(name.to_owned()));
        }
        let path = self.dir.join(format!("call-{name}"));
        fs::create_dir(&path).map_err(io(format!("create the call group {}", path.display())))?;
        let group = CallGroup { path };
        require_kill(&group.path)?;
        group.limit(limits)?;
        Ok(group)
    }
}

impl CallGroup {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Sends `SIGKILL` to every process in the group, including those that left the program's process group.
    pub fn kill(&self) -> Result<()> {
        self.write("cgroup.kill", "1", "kill the processes")
    }

    fn limit(&self, limits: &Limits) -> Result<()> {
        let memory = limits.memory_mb.saturating_mul(1 << 20);
        self.write("memory.max", &memory.to_string(), "set the memory limit")?;
        // Absent when the kernel accounts no swap (cgroup.memory=noswap): then there is none to turn off.
        match self.write("memory.swap.max", "0", "turn off swap") {
            Err(SandboxError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {}
            other => other?,
        }
        self.write("pids.max", &limits.pids.to_string(), "set the process limit")
    }

    /// Writes an existing interface file; never creates one.
    fn write(&self, file: &str, value: &str, step: &str) -> Result<()> {
        OpenOptions::new()
            .write(true)
            .open(self.path.join(file))
            .and_then(|mut handle| handle.write_all(value.as_bytes()))
            .map_err(io(format!("{step} of the call group {}", self.path.display())))
    }
}

/// Without `cgroup.kill` (before Linux 5.14) a call group could not end every process in it, so it is refused.
fn require_kill(group: &Path) -> Result<()> {
    if group.join("cgroup.kill").is_file() { Ok(()) } else { Err(SandboxError::NoCgroupKill(group.to_path_buf())) }
}

impl Drop for CallGroup {
    fn drop(&mut self) {
        let _ = self.kill();
        // The directory is busy until the killed processes have exited.
        for _ in 0..REMOVE_ATTEMPTS {
            match fs::remove_dir(&self.path) {
                Err(error) if error.raw_os_error() == Some(libc::EBUSY) => thread::sleep(REMOVE_PAUSE),
                _ => return,
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_call_group_name_must_be_a_single_file_name() {
        let dir = tempfile::tempdir().unwrap();
        let delegation = Delegation { dir: dir.path().to_path_buf() };
        let limits = Limits { memory_mb: 64, pids: 8, timeout_s: 5, cgroup: None };
        for name in ["", ".", "..", "a/b", "/abs"] {
            let error = delegation.call_group(name, &limits).unwrap_err();
            assert!(matches!(error, SandboxError::CallGroupName(_)), "{name:?}: {error}");
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_group_without_cgroup_kill_is_refused_and_one_with_it_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let error = require_kill(dir.path()).unwrap_err();
        assert!(matches!(error, SandboxError::NoCgroupKill(_)), "{error}");
        fs::write(dir.path().join("cgroup.kill"), "").unwrap();
        require_kill(dir.path()).unwrap();
    }

    #[test]
    fn a_call_group_on_a_kernel_without_cgroup_kill_is_refused_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let delegation = Delegation { dir: dir.path().to_path_buf() };
        let limits = Limits { memory_mb: 64, pids: 8, timeout_s: 5, cgroup: None };
        let error = delegation.call_group("old-kernel", &limits).unwrap_err();
        assert!(matches!(error, SandboxError::NoCgroupKill(_)), "{error}");
        assert!(error.to_string().contains("5.14"), "{error}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_group_without_swap_accounting_gets_its_memory_and_process_limits() {
        let dir = tempfile::tempdir().unwrap();
        for file in ["memory.max", "pids.max"] {
            fs::write(dir.path().join(file), "").unwrap();
        }
        let group = CallGroup { path: dir.path().to_path_buf() };
        group.limit(&Limits { memory_mb: 64, pids: 8, timeout_s: 5, cgroup: None }).unwrap();
        assert_eq!(fs::read_to_string(dir.path().join("memory.max")).unwrap(), (64u64 << 20).to_string());
        assert_eq!(fs::read_to_string(dir.path().join("pids.max")).unwrap(), "8");
        assert!(!dir.path().join("memory.swap.max").exists());
    }
}
