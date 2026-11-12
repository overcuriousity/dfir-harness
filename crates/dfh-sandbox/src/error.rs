use std::io;

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("The sandbox could not {step} ({source}).")]
    Sys { step: String, source: nix::Error },
    #[error("The sandbox could not {step} ({source}).")]
    Io { step: String, source: io::Error },
    /// Opening a path of the view or of the new root failed: the view is wrong, whatever the kernel offers.
    #[error("The sandbox could not {step} ({source}).")]
    ViewPath { step: String, source: nix::Error },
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
    #[error("The worker's launcher ended before the {0} could ask to end with it.")]
    Orphaned(&'static str),
    /// A namespace step the kernel refused before anything ran; the launcher runs the call without namespaces.
    /// `phrase` names what is missing.
    #[error("{cause}")]
    NamespaceRefused { phrase: &'static str, cause: Box<SandboxError> },
    #[error("The worker's namespace stage ended before init could ask to end with it.")]
    InitOrphaned,
    #[error("The sandbox refuses {} because a symbolic link lies on its way; name the real path, or remove the link if a program planted it.", .0.display())]
    LinkInPath(std::path::PathBuf),
    #[error("The sandbox refuses {} because it is not an absolute path without `.` or `..`.", .0.display())]
    NotAPlainPath(std::path::PathBuf),
    #[error("The sandbox could not find the mount it made on {}, so it cannot set its flags.", .0.display())]
    MountMissing(std::path::PathBuf),
    #[error("The sandbox must hide {}, but it no longer exists; restore it before the next call.", .0.display())]
    MaskTargetMissing(std::path::PathBuf),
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
    #[error("The sandbox could not make a private home directory under /tmp ({0}).")]
    Home(io::Error),
    #[error("The sandbox's {stage} ended without a report ({status}).")]
    NoReport { stage: &'static str, status: std::process::ExitStatus },
}

pub type Result<T> = std::result::Result<T, SandboxError>;

pub(crate) fn sys(step: impl Into<String>) -> impl FnOnce(nix::Error) -> SandboxError {
    let step = step.into();
    move |source| SandboxError::Sys { step, source }
}

/// For opening a path, as opposed to a system call that the kernel may refuse to a namespace.
pub(crate) fn view_path(step: impl Into<String>) -> impl FnOnce(nix::Error) -> SandboxError {
    let step = step.into();
    move |source| SandboxError::ViewPath { step, source }
}

/// For a namespace step whose failure means the kernel offers no usable user namespace.
pub(crate) fn refused(phrase: &'static str) -> impl FnOnce(SandboxError) -> SandboxError {
    move |cause| SandboxError::NamespaceRefused { phrase, cause: Box::new(cause) }
}

/// [`refused`] for the kernel's refusal of a step (`EPERM`, `EACCES`); any other error passes unchanged.
pub(crate) fn refused_if_denied(phrase: &'static str) -> impl FnOnce(SandboxError) -> SandboxError {
    move |error| match error {
        SandboxError::Sys { source: nix::Error::EPERM | nix::Error::EACCES, .. } => refused(phrase)(error),
        error => error,
    }
}

pub(crate) fn io(step: impl Into<String>) -> impl FnOnce(io::Error) -> SandboxError {
    let step = step.into();
    move |source| SandboxError::Io { step, source }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn phrase(error: SandboxError) -> Option<&'static str> {
        match refused_if_denied("user namespace")(error) {
            SandboxError::NamespaceRefused { phrase, .. } => Some(phrase),
            _ => None,
        }
    }

    #[test]
    fn only_the_kernels_refusal_of_a_step_is_a_refused_namespace() {
        assert_eq!(phrase(sys("mount a tmpfs")(nix::Error::EPERM)), Some("user namespace"));
        assert_eq!(phrase(sys("set the host name")(nix::Error::EACCES)), Some("user namespace"));
        assert_eq!(phrase(sys("mount a tmpfs")(nix::Error::ENOENT)), None);
        assert_eq!(phrase(SandboxError::LinkInPath("/w/link".into())), None);
        assert_eq!(phrase(view_path("open /w/locked/ev")(nix::Error::EACCES)), None);
        assert_eq!(phrase(io("find /w")(io::Error::from(io::ErrorKind::PermissionDenied))), None);
    }
}
