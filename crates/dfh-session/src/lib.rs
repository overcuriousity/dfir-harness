//! Session log and evidence records.

mod blob;
pub mod canonical;
mod entry;
mod error;
mod log;
pub mod merkle;
mod paths;

pub use blob::{BlobRef, BlobWriter};
pub use entry::{ALL_TYPES, Entry, EntryType, TreeHead};
pub use error::SessionError;
pub use log::{Session, SessionInfo, list_sessions, read_entries, resolve_session};
pub use paths::workdir_key;

pub const FORMAT: u32 = 1;

pub type Hash = [u8; 32];
pub type Result<T> = std::result::Result<T, SessionError>;
