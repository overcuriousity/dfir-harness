use std::path::PathBuf;

/// Failures of the agent crate; each message is one complete sentence.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("The allow file {} could not be read or written: {}.", path.display(), sentence_tail(source.to_string()))]
    AllowIo { path: PathBuf, source: std::io::Error },
    #[error("The allow file {} does not parse at line {line}: {}.", path.display(), sentence_tail(detail.clone()))]
    AllowSyntax { path: PathBuf, line: usize, detail: String },
    #[error("The allow file {} holds a value of the wrong type for {key}, which must be a list of strings.", path.display())]
    AllowType { path: PathBuf, key: String },
    #[error("The working directory {} is not valid UTF-8, so it cannot be a key of the allow file.", path.display())]
    AllowWorkdir { path: PathBuf },
    #[error("The network proxy could not listen on {}: {}.", path.display(), sentence_tail(source.to_string()))]
    ProxyListen { path: PathBuf, source: std::io::Error },
}

pub type Result<T> = std::result::Result<T, AgentError>;

/// Trims an inner message so that the sentence around it ends in exactly one period.
fn sentence_tail(message: String) -> String {
    message.trim().trim_end_matches('.').replace('\n', " ")
}
