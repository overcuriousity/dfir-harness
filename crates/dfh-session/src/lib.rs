//! Session log and evidence records.

pub mod canonical;
mod error;
pub mod merkle;

pub use error::SessionError;

pub type Hash = [u8; 32];
pub type Result<T> = std::result::Result<T, SessionError>;
