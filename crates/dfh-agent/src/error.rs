/// Failures of the agent crate; each message is one complete sentence.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("The allow file could not be read or written: {0}.")]
    AllowFile(String),
}

pub type Result<T> = std::result::Result<T, AgentError>;
