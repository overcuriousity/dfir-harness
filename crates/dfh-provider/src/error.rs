//! The provider crate's error type.

/// What can go wrong talking to a model endpoint.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    /// The request does not fit the model's context window.
    #[error("context overflow: {0}")]
    Overflow(String),
    /// The server answered with an error status.
    #[error("the server answered {code}: {body}")]
    Status { code: u16, body: String },
    /// The connection could not be made or broke.
    #[error("connection failed: {0}")]
    Connect(String),
    /// The server's reply was not what the protocol allows.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The model configuration is unusable.
    #[error("configuration error: {0}")]
    Config(String),
}

/// The crate's result type.
pub type Result<T> = std::result::Result<T, ProviderError>;
