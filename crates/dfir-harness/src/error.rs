use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("{0}")]
    Config(String),
    #[error("{0}")]
    Session(#[from] dfh_session::SessionError),
    #[error("{0}")]
    Agent(#[from] dfh_agent::AgentError),
    /// one complete sentence, shown as it is
    #[error("{0}")]
    Message(String),
    /// one complete sentence about the command line, shown as it is; exit code 2
    #[error("{0}")]
    Usage(String),
    #[error("Could not read {}: {source}.", path.display())]
    Io { path: PathBuf, source: std::io::Error },
}

pub type Result<T> = std::result::Result<T, CliError>;
