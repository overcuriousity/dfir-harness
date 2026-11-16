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
    #[error("The {what} {} cannot be used: {}.", path.display(), sentence_tail(source.to_string()))]
    Path { what: &'static str, path: PathBuf, source: std::io::Error },
    #[error("The working directory {} lies inside {}, which holds files of the harness that no call may see; work in another directory.", workdir.display(), path.display())]
    MaskedWorkdir { workdir: PathBuf, path: PathBuf },
    #[error("The {what} {} lies in {fresh}, which every call gets fresh from the sandbox, so no call would see it; use a directory elsewhere.", path.display())]
    FreshMount { what: &'static str, path: PathBuf, fresh: &'static str },
    #[error("The {what} / is the whole file system, which no call may see as one path; name a directory instead.")]
    WholeFileSystem { what: &'static str },
    #[error("The working directory {} lies inside the read-only input {}, where it would make the evidence writable; work in another directory.", workdir.display(), input.display())]
    WorkdirInInput { workdir: PathBuf, input: PathBuf },
    #[error("The startup probe of the sandbox failed: {}.", sentence_tail(.0.clone()))]
    Probe(String),
    #[error("The session log could not be written: {}.", sentence_tail(.0.to_string()))]
    Session(#[from] dfh_session::SessionError),
    #[error("The session log could not be written: {}.", sentence_tail(.0.to_string()))]
    LogTask(tokio::task::JoinError),
    #[error("The output of the tool call could not be stored: {}.", sentence_tail(.0.to_string()))]
    Output(std::io::Error),
    #[error("A session entry could not be encoded: {}.", sentence_tail(.0.to_string()))]
    Encode(#[from] serde_json::Error),
    #[error("The read-only inputs could not be hashed: {}.", sentence_tail(.0.clone()))]
    HashInputs(String),
    #[error("No model named `{0}` is configured; add a [models.{0}] table or choose another model.")]
    UnknownModel(String),
    #[error("The model client could not be set up: {}.", sentence_tail(.0.to_string()))]
    Model(dfh_provider::ProviderError),
    #[error("A background task of the agent failed: {}.", sentence_tail(.0.to_string()))]
    Task(tokio::task::JoinError),
    #[error("The agent has stopped, so it takes no more commands.")]
    Stopped,
    #[error("Wait for the run to finish or abort it first.")]
    Busy,
    #[error("No entry of this session has the id `{0}`.")]
    UnknownEntry(String),
    #[error("Nothing to compact yet.")]
    NothingToCompact,
    #[error("The conversation could not be compacted: {}.", sentence_tail(.0.clone()))]
    Compaction(String),
    #[error("The model change was aborted.")]
    ModelChangeAborted,
    #[error("No model named `{name}`. The models are: {known}.")]
    NoSuchModel { name: String, known: String },
}

pub type Result<T> = std::result::Result<T, AgentError>;

/// Trims an inner message so that the sentence around it ends in exactly one period.
fn sentence_tail(message: String) -> String {
    message.trim().trim_end_matches('.').replace('\n', " ")
}
