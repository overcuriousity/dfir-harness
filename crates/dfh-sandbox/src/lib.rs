//! Namespace, Landlock and seccomp sandbox.

pub mod cgroup;
mod error;
mod protocol;
mod view;
mod worker;

pub use error::{Result, SandboxError};
pub use protocol::{
    Applied, CallKind, FsView, LevelRequest, Limits, NetEnforcement, NetworkRoute, TextEdit, ToolRequest, UidMode,
    WorkerReport, WorkerRequest,
};
pub use view::{Mount, MountSource, fixed_path, plan_mounts, resolve_program};
pub use worker::{WORKER_ARG, probe_command, worker_command, worker_main};
