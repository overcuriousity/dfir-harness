use std::io;

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("The sandbox could not {step} ({source}).")]
    Sys { step: String, source: nix::Error },
    #[error("The sandbox could not {step} ({source}).")]
    Io { step: String, source: io::Error },
    #[error("The sandbox could not drop its capabilities ({0}).")]
    Caps(#[from] caps::errors::CapsError),
    #[error("The call group name {0:?} is not a single file name; use letters, digits, '-' or '_'.")]
    CallGroupName(String),
    #[error("The call group {} has no cgroup.kill, so its processes are limited by rlimits instead; Linux 5.14 or later provides it.", .0.display())]
    NoCgroupKill(std::path::PathBuf),
    #[error("The worker does not understand the arguments {0:?}; it is started only by dfir-harness itself.")]
    Usage(Vec<String>),
}

pub type Result<T> = std::result::Result<T, SandboxError>;

pub(crate) fn sys(step: impl Into<String>) -> impl FnOnce(nix::Error) -> SandboxError {
    let step = step.into();
    move |source| SandboxError::Sys { step, source }
}

pub(crate) fn io(step: impl Into<String>) -> impl FnOnce(io::Error) -> SandboxError {
    let step = step.into();
    move |source| SandboxError::Io { step, source }
}
