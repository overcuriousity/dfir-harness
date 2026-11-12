//! The request protocol between the harness and one worker process.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub memory_mb: u64,
    pub pids: u64,
    pub timeout_s: u64,
    /// A call group the worker joins before anything else.
    pub cgroup: Option<PathBuf>,
}
