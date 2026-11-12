use std::path::PathBuf;

use dfh_session::{Gpg, VerifyOptions, verify};

use super::{Context, resolve};
use crate::error::Result;

/// Where the seal copies are checked.
pub enum SealDir {
    FromConfig,
    Given(PathBuf),
    None,
}

pub fn run(context: &Context, session: &str, verbose: bool, seal_dir: SealDir) -> Result<i32> {
    let dir = resolve(context, session)?;
    let gpg = Gpg::find(None);
    let seal_dir = match seal_dir {
        SealDir::FromConfig => {
            (!context.config.log.seal_dir.is_empty()).then(|| PathBuf::from(&context.config.log.seal_dir))
        }
        SealDir::Given(dir) => Some(dir),
        SealDir::None => None,
    };
    let options = VerifyOptions { gpg: gpg.as_ref(), seal_dir: seal_dir.as_deref(), rebuilder: None };
    let report = verify(&dir, &options)?;
    print!("{}", report.render(verbose));
    Ok(report.exit_code())
}
