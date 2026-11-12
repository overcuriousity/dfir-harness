use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("Could not read or write {}: {source}.", path.display())]
    Io { path: PathBuf, source: std::io::Error },
    #[error("A session record is malformed: {0}.")]
    Malformed(String),
    #[error("The session is open in another process.")]
    Locked(PathBuf),
    #[error("No session or record matches {0}.")]
    NotFound(String),
    #[error("{0} matches more than one session; use a longer prefix.")]
    Ambiguous(String),
    #[error("gpg failed: {0}.")]
    Gpg(String),
    /// one complete sentence, shown as it is
    #[error("{0}")]
    Refused(String),
}
