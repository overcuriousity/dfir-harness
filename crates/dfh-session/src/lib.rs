//! Session log and evidence records.

mod blob;
pub mod canonical;
mod entry;
mod error;
mod export;
mod gpg;
mod log;
pub mod merkle;
mod paths;
mod seal;
mod verify;

#[cfg(feature = "testkit")]
pub mod testkit;

pub use blob::{BlobRef, BlobWriter};
pub use entry::{ALL_TYPES, Entry, EntryType, TreeHead};
pub use error::SessionError;
pub use export::{ExportOutcome, VERIFY_PY, export};
pub use gpg::{Gpg, SignatureCheck};
pub use log::{Session, SessionInfo, list_sessions, read_entries, resolve_session};
pub use paths::workdir_key;
pub use seal::{SealOutcome, SealReason, Signing, seal, seal_payload, sign_unsigned};
pub use verify::{Finding, Level, Report, RequestRebuilder, VerifyOptions, verify};

pub const FORMAT: u32 = 1;

pub type Hash = [u8; 32];
pub type Result<T> = std::result::Result<T, SessionError>;
