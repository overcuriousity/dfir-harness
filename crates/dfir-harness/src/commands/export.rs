use std::path::Path;

use dfh_session::export;

use super::{Context, SigningParts, print, resolve};
use crate::error::Result;

pub fn run(context: &Context, session: &str, out: &Path) -> Result<i32> {
    let dir = resolve(context, session)?;
    let parts = SigningParts::from_config(&context.config, true);
    parts.warn_if_unable_to_sign();
    let outcome = export(&dir, out, &parts.signing())?;
    for warning in &outcome.warnings {
        eprintln!("{warning}");
    }
    let manifest = if outcome.manifest_signed { "signed" } else { "unsigned" };
    let mut text = format!("Exported {} files to {}, manifest {manifest}.\n", outcome.files, outcome.out_dir.display());
    if !outcome.signers.is_empty() {
        text.push_str(&format!("Signers: {}\n", outcome.signers.join(", ")));
    }
    print(&text)?;
    Ok(0)
}
