//! Namespace, Landlock and seccomp sandbox.

pub mod cgroup;
mod error;
mod protocol;
mod worker;

pub use error::{Result, SandboxError};
pub use protocol::Limits;
pub use worker::{WORKER_ARG, worker_command, worker_main};
