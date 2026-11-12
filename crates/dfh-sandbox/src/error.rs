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
    #[error("The worker could not read its request ({0}); the request is written only by dfir-harness itself.")]
    Request(#[from] serde_json::Error),
    #[error("The sandbox cannot run {0} yet; this build of the worker runs programs only.")]
    NotYet(&'static str),
    #[error("The worker's launcher ended before the namespace stage could ask to end with it.")]
    Orphaned,
    #[error("The worker's namespace stage ended before init could ask to end with it.")]
    InitOrphaned,
    #[error("The sandbox refuses {} because a symbolic link lies on its way; name the real path, or remove the link if a program planted it.", .0.display())]
    LinkInPath(std::path::PathBuf),
    #[error("The sandbox refuses {} because it is not an absolute path without `.` or `..`.", .0.display())]
    NotAPlainPath(std::path::PathBuf),
    #[error("The sandbox could not find the mount it made on {}, so it cannot set its flags.", .0.display())]
    MountMissing(std::path::PathBuf),
    #[error("The sandbox could not build its system-call filter ({0}).")]
    Seccomp(#[from] seccompiler::Error),
    #[error("The sandbox could not restrict the file system with Landlock ({0}).")]
    Landlock(#[from] landlock::RulesetError),
    #[error("The sandbox could not open a path for its Landlock rules ({0}).")]
    LandlockPath(#[from] landlock::PathFdError),
    #[error(
        "The sandbox could not empty the capability bounding set (CapBnd {0} remains); this kernel knows capabilities that this build cannot drop."
    )]
    BoundingSet(String),
    #[error("The sandbox's {stage} ended without a report ({status}).")]
    NoReport { stage: &'static str, status: std::process::ExitStatus },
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
