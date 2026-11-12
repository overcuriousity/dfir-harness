//! Namespace, Landlock and seccomp sandbox.

mod error;
mod worker;

pub use error::{Result, SandboxError};
pub use worker::{WORKER_ARG, worker_command, worker_main};
