use dfh_session::{SealReason, seal, sign_unsigned};

use super::{Context, SigningParts, print, resolve};
use crate::error::{CliError, Result};

pub fn run(context: &Context, session: &str, sign_only: bool) -> Result<i32> {
    let dir = resolve(context, session)?;
    let parts = SigningParts::from_config(&context.config, true);
    if sign_only {
        if parts.key.is_none() {
            return Err(CliError::Message("There is no signing key; set `log.gpg_key` in config.toml.".into()));
        }
        if parts.gpg.is_none() {
            return Err(CliError::Message("gpg was not found on PATH, so nothing can be signed.".into()));
        }
        let signed = sign_unsigned(&dir, &parts.signing())?;
        let text = if signed.is_empty() {
            "No unsigned seals.\n".to_string()
        } else {
            signed.iter().map(|file| format!("{}\n", file.display())).collect()
        };
        print(&text)?;
        return Ok(0);
    }
    parts.warn_if_unable_to_sign();
    let Some(outcome) = seal(&dir, SealReason::Manual, &parts.signing())? else {
        return Err(CliError::Message("The seal was not written.".into()));
    };
    if let Some(warning) = &outcome.warning {
        eprintln!("{warning}");
    }
    let how = if outcome.signed { format!("signed by {}", signer(&parts, &outcome.file)) } else { "unsigned".into() };
    let mut text = format!("Sealed {} entries, {how}: {}\n", outcome.tree_size, outcome.file.display());
    if let Some(copy) = &outcome.copy {
        text.push_str(&format!("Copy: {}\n", copy.display()));
    }
    print(&text)?;
    Ok(0)
}

/// The fingerprint that gpg reports for the signature, so a key given by name or short id is shown in full.
fn signer(parts: &SigningParts, file: &std::path::Path) -> String {
    let checked = parts
        .gpg
        .as_ref()
        .zip(std::fs::read_to_string(file).ok())
        .and_then(|(gpg, block)| gpg.verify_clearsigned(&block).fingerprint);
    checked.or_else(|| parts.key.clone()).unwrap_or_default()
}
