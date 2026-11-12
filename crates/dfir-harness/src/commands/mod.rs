mod export;
mod run_tool;
mod seal;
mod verify;

use std::collections::BTreeMap;
use std::path::PathBuf;

use dfh_session::{Gpg, SessionError, Signing};

use crate::cli::{Cli, Command};
use crate::config::Config;
use crate::error::{CliError, Result};
use crate::paths;

/// Everything a command needs from the process, read once in `main`.
pub struct Context {
    pub config: Config,
    pub env: BTreeMap<String, String>,
}

pub fn run(cli: Cli, context: &Context) -> Result<i32> {
    match cli.command {
        Some(Command::Verify { session, verbose, seal_dir, no_seal_dir }) => {
            let seal_dir = match (no_seal_dir, seal_dir) {
                (true, _) => verify::SealDir::None,
                (false, Some(dir)) => verify::SealDir::Given(dir),
                (false, None) => verify::SealDir::FromConfig,
            };
            verify::run(context, &session, verbose, seal_dir)
        }
        Some(Command::Export { session, out }) => export::run(context, &session, &out),
        Some(Command::Seal { session, sign_unsigned }) => seal::run(context, &session, sign_unsigned),
        Some(Command::Sessions) => later("sessions", 4),
        Some(Command::RunTool(flags)) => run_tool::run(context, &flags),
        None => later("The agent", 3),
    }
}

fn later(name: &str, stage: u8) -> Result<i32> {
    Err(CliError::Message(format!("{name} arrives in stage {stage}.")))
}

pub(crate) fn resolve(context: &Context, arg: &str) -> Result<PathBuf> {
    dfh_session::resolve_session(&paths::sessions_root(&context.env), arg).map_err(|error| match error {
        SessionError::NotFound(arg) => CliError::Message(format!("No session matches `{arg}`.")),
        other => other.into(),
    })
}

pub(crate) struct SigningParts {
    pub gpg: Option<Gpg>,
    pub key: Option<String>,
    pub seal_dir: Option<PathBuf>,
}

impl SigningParts {
    /// An empty `log.gpg_key` or `log.seal_dir` means unset. A shell can show a pinentry, so gpg may take the tty.
    pub fn from_config(config: &Config, allow_tty: bool) -> SigningParts {
        let some = |text: &str| (!text.is_empty()).then(|| text.to_string());
        SigningParts {
            gpg: Gpg::find(None).map(|gpg| gpg.allow_tty(allow_tty)),
            key: some(&config.log.gpg_key),
            seal_dir: some(&config.log.seal_dir).map(PathBuf::from),
        }
    }

    pub fn signing(&self) -> Signing<'_> {
        Signing { gpg: self.gpg.as_ref(), key: self.key.as_deref(), seal_dir: self.seal_dir.as_deref() }
    }

    pub fn warn_if_unable_to_sign(&self) {
        if self.key.is_some() && self.gpg.is_none() {
            eprintln!("gpg was not found on PATH, so nothing can be signed.");
        }
    }
}
