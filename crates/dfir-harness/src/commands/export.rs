use std::path::Path;

use dfh_session::export;

use super::{Context, SigningParts, resolve};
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
    println!("Exported {} files to {}, manifest {manifest}.", outcome.files, outcome.out_dir.display());
    if !outcome.signers.is_empty() {
        println!("Signers: {}", outcome.signers.join(", "));
    }
    Ok(0)
}
