mod export;
mod run_tool;
mod seal;
mod verify;

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use dfh_sandbox::Applied;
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
        None => crate::modes::run(context, &cli.agent),
    }
}

/// Writes `text` to stdout. A reader that has gone away (`… | head -1`) is no error: `Ok(false)` tells the caller
/// to stop writing and end quietly. Any other failure is one sentence.
pub(crate) fn print(text: &str) -> Result<bool> {
    let mut stdout = io::stdout().lock();
    match stdout.write_all(text.as_bytes()).and_then(|()| stdout.flush()) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(error) => Err(CliError::Message(format!("The output could not be written: {error}."))),
    }
}

/// R40: below the full level, the harness directories a call can reach, as one sentence (without `warning: `).
/// Those inside the working directory or an input; all of them when neither Landlock nor a mount namespace confines
/// the call (the level `off` included). `layers` is what calls run under (`ToolRunner::expected`).
pub(crate) fn exposure_warning(
    layers: &Applied,
    dirs: &[Option<PathBuf>],
    workdir: &Path,
    ro_paths: &[PathBuf],
) -> Option<String> {
    if layers.level == "full" {
        return None;
    }
    let unconfined = layers.landlock_abi.is_none() && !layers.mountns;
    let exposed: Vec<String> = dirs
        .iter()
        .flatten()
        .filter_map(|dir| dir.canonicalize().ok())
        .filter(|dir| {
            unconfined
                || std::iter::once(workdir)
                    .chain(ro_paths.iter().map(PathBuf::as_path))
                    .any(|seen| dir.starts_with(seen))
        })
        .map(|dir| dir.display().to_string())
        .collect();
    (!exposed.is_empty()).then(|| {
        format!(
            "at the level {} the sandbox cannot hide {}, so tool calls could read or change them.",
            layers.level,
            exposed.join(" and ")
        )
    })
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
