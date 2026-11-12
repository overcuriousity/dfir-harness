//! Namespace, Landlock and seccomp sandbox.

mod builtin;
pub mod cgroup;
mod error;
mod protocol;
mod view;
mod worker;

pub use builtin::{BuiltinResult, HEXDUMP_DEFAULT, IMAGE_MAX_BYTES, READ_MAX_BYTES, READ_MAX_LINES};
pub use error::{Result, SandboxError};
pub use protocol::{
    Applied, CallKind, FsView, LevelRequest, Limits, NetEnforcement, NetworkRoute, TextEdit, ToolRequest, UidMode,
    WorkerReport, WorkerRequest, missing,
};
pub use view::{Mount, MountSource, Program, Unresolved, fixed_path, plan_mounts, resolve_program};
pub use worker::{WORKER_ARG, probe_command, worker_command, worker_main};
