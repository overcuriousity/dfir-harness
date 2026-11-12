use dfh_session::{Gpg, VerifyOptions, verify};

use super::{Context, resolve};
use crate::error::Result;

pub fn run(context: &Context, session: &str, verbose: bool) -> Result<i32> {
    let dir = resolve(context, session)?;
    let gpg = Gpg::find(None);
    let seal_dir =
        (!context.config.log.seal_dir.is_empty()).then(|| std::path::PathBuf::from(&context.config.log.seal_dir));
    let options = VerifyOptions { gpg: gpg.as_ref(), seal_dir: seal_dir.as_deref(), rebuilder: None };
    let report = verify(&dir, &options)?;
    print!("{}", report.render(verbose));
    Ok(report.exit_code())
}
